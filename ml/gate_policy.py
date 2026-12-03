"""
gate_policy.py - WHEN and HOW to (re)calibrate the per-role conformal deception gate.

ml/safe_deception.py guarantees P(legitimate session ever deceived) <= alpha only if calibration and
evaluation sessions are exchangeable. evaluation/GATE_RECALIBRATION.md isolates why a time-ordered
calibration breaks that (the calibration window did not cover the weekly cycle: sessions at weekends
and off-hours have systematically higher maxima than Mon-Thu daytime sessions) and tests policies. This
module is the policy that came out of it. It is NEW code and changes nothing in safe_deception.py; it
only calls conformal_threshold() and, optionally, builds DeceptionGate objects from its output.

The policy (defaults in PolicyConfig)
-------------------------------------
1. Window.  Calibrate on the legitimate sessions that started in the most recent `window_days`
   (default 14) before `now`, and only sessions the detector was NOT trained on.
2. Coverage rule (the important one).  The window must span whole weeks (a multiple of 7 days, or at
   least `min_window_days`, default 7) so that every day of the week is represented. A window shorter
   than a week is refused: it was the cause of the excess.
3. Cells.  Thresholds per role x day-type ("weekday" = Mon-Fri 07:00-19:00 UTC session start,
   "offhours" = weekends and nights). A cell with fewer than ceil(1/alpha_eff) - 1 sessions falls back to the
   role-level threshold (all day-types); a role with too few sessions falls back to +inf (gate off for
   that role, the fail-safe of safe_deception). Non-clinical groups use the pooled threshold.
4. Margin.  The thresholds use alpha_eff = alpha * margin (default margin 0.7) to absorb the small residual
   excess that remains.
5. Schedule.  Refit every `recalibrate_every_days` (default 7). `recalibration_due()` also reports an
   early refit when the realised rate on verified-legitimate sessions is significantly above alpha
   (safe_deception.monitor).
6. Refusal.  `fit_policy_gate` raises InsufficientCalibrationError when the window holds fewer than
   `min_total_sessions` legitimate sessions or covers fewer than `min_window_days` days, rather than
   returning a gate that silently never deceives or deceives on a thin sample.

All times are timezone-aware UTC (or naive and treated as UTC); decide day-type from the session START.
"""
from __future__ import annotations

import math
import os
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone

import numpy as np

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
from safe_deception import DeceptionGate, conformal_threshold, monitor  # noqa: E402

WEEKDAY, OFFHOURS = "weekday", "offhours"
DAYTYPES = (WEEKDAY, OFFHOURS)
DAY_START_HOUR, DAY_END_HOUR = 7, 19        # weekday daytime = [07:00, 19:00) UTC


class InsufficientCalibrationError(ValueError):
    """The calibration window cannot support a gate; the caller must keep the previous gate (or none)."""


@dataclass(frozen=True)
class PolicyConfig:
    alpha_noise: float = 0.01
    alpha_full_factor: float = 0.2          # alpha_full = alpha_noise * factor, as gate_scaling.py
    margin: float = 0.7                     # alpha_eff = alpha * margin
    window_days: float = 14.0
    min_window_days: float = 7.0            # coverage rule: the window must span at least a week
    recalibrate_every_days: float = 7.0
    grouping: str = "role_daytype"          # "role" or "role_daytype"
    min_total_sessions: int = 0             # 0 = derived: ceil(1/alpha_eff) - 1 sessions overall
    nonclinical_groups: tuple = ("unauthenticated",)
    monitor_delta: float = 0.01

    def alpha_eff(self, alpha: float | None = None) -> float:
        a = self.alpha_noise if alpha is None else alpha
        return a * self.margin

    def validate(self) -> None:
        if not 0 < self.alpha_noise < 1:
            raise ValueError("alpha_noise must be in (0, 1)")
        if not 0 < self.margin <= 1:
            raise ValueError("margin must be in (0, 1]")
        if self.grouping not in ("role", "role_daytype"):
            raise ValueError("grouping must be 'role' or 'role_daytype'")
        if self.window_days < self.min_window_days:
            raise ValueError("window_days must be >= min_window_days")


# --------------------------------------------------------------------------- day types and windows
def _to_dt64(x) -> np.ndarray:
    """Array of UTC datetimes as numpy datetime64[s] (naive values are taken as UTC)."""
    arr = np.asarray(x)
    if arr.dtype.kind != "M":
        arr = np.array([_one_to_dt64(v) for v in arr.ravel()], dtype="datetime64[s]").reshape(arr.shape)
    return arr.astype("datetime64[s]")


def _one_to_dt64(v) -> np.datetime64:
    if isinstance(v, datetime):
        if v.tzinfo is not None:
            v = v.astimezone(timezone.utc).replace(tzinfo=None)
        return np.datetime64(v, "s")
    return np.datetime64(v, "s")


def day_type(starts) -> np.ndarray:
    """'weekday' for Mon-Fri sessions starting 07:00-18:59 UTC, 'offhours' otherwise (weekend or night).
    Accepts one datetime or an array-like of them; returns a string array."""
    t = _to_dt64(starts)
    days = t.astype("datetime64[D]")
    dow = (days.astype(np.int64) + 3) % 7              # 1970-01-01 was a Thursday -> Monday = 0
    hour = ((t - days).astype("timedelta64[s]").astype(np.int64) // 3600)
    off = (dow >= 5) | (hour < DAY_START_HOUR) | (hour >= DAY_END_HOUR)
    return np.where(off, OFFHOURS, WEEKDAY)


def select_window(starts, now, window_days: float) -> np.ndarray:
    """Boolean mask of sessions that started in [now - window_days, now)."""
    t = _to_dt64(starts)
    hi = _one_to_dt64(now)
    lo = hi - np.timedelta64(int(round(window_days * 86400)), "s")
    return (t >= lo) & (t < hi)


def window_span_days(starts, mask: np.ndarray | None = None) -> float:
    """Days between the first and last selected session start (0 if fewer than two sessions)."""
    t = _to_dt64(starts)
    if mask is not None:
        t = t[mask]
    if len(t) < 2:
        return 0.0
    return float((t.max() - t.min()) / np.timedelta64(1, "D"))


def covered_daytypes(starts, groups=None, mask=None) -> set[str]:
    t = _to_dt64(starts)
    if mask is not None:
        t = t[mask]
    return set(np.unique(day_type(t)).tolist()) if len(t) else set()


# --------------------------------------------------------------------------- scheduling
def recalibration_due(last_fit, now, cfg: PolicyConfig = PolicyConfig(), recent_legit_deceived=None) -> dict:
    """Is a refit due?  Reasons: no previous fit, schedule (>= recalibrate_every_days since last_fit), or the
    realised rate on verified-legitimate sessions since last_fit is significantly above alpha
    (recent_legit_deceived: boolean array, True = a verified-legitimate session that was deceived).
    Returns {"due": bool, "reason": str, "age_days": float|None, "monitor": dict|None}."""
    if last_fit is None:
        return {"due": True, "reason": "never_fitted", "age_days": None, "monitor": None}
    age = float((_one_to_dt64(now) - _one_to_dt64(last_fit)) / np.timedelta64(1, "D"))
    mon = None
    if recent_legit_deceived is not None and len(recent_legit_deceived):
        mon = monitor(np.asarray(recent_legit_deceived, dtype=bool), cfg.alpha_noise, cfg.monitor_delta)
        if mon["violated"]:
            return {"due": True, "reason": "realised_rate_above_alpha", "age_days": age, "monitor": mon}
    if age >= cfg.recalibrate_every_days:
        return {"due": True, "reason": "schedule", "age_days": age, "monitor": mon}
    return {"due": False, "reason": "fresh", "age_days": age, "monitor": mon}


# --------------------------------------------------------------------------- fitting
@dataclass
class PolicyGate:
    """Thresholds per (group, day_type) at two levels, plus the pooled level for non-clinical groups."""
    cfg: PolicyConfig
    fitted_at: object = None
    window: tuple = (None, None)
    n_total: int = 0
    n_role: dict = field(default_factory=dict)
    cell_tau: dict = field(default_factory=dict)      # (group, daytype) -> {"noise","full","n","source"}
    pooled: tuple = (float("inf"), float("inf"))

    def thresholds(self, group: str | None, daytype: str = WEEKDAY) -> tuple[float, float]:
        inf = float("inf")
        if group is None or str(group) in self.cfg.nonclinical_groups:
            return self.pooled
        c = self.cell_tau.get((str(group), daytype))
        return (inf, inf) if c is None else (c["noise"], c["full"])

    def level(self, running_max: float, group: str | None, daytype: str = WEEKDAY) -> str:
        tn, tf = self.thresholds(group, daytype)
        return "full" if running_max > tf else ("noise_only" if running_max > tn else "none")

    def roles_off(self) -> list[str]:
        """Roles whose gate is switched off (tau = inf) in every day-type."""
        roles = {g for g, _ in self.cell_tau}
        return sorted(r for r in roles if all(np.isinf(self.cell_tau[(r, d)]["noise"]) for d in DAYTYPES if (r, d) in self.cell_tau))

    def to_deception_gate(self, daytype: str) -> DeceptionGate:
        """A DeceptionGate whose group_tau holds this policy's thresholds for one day-type, so existing code
        (gate.level(running_max, role), decide_sessions) works unchanged when the caller picks the gate by the
        session's day-type: gate = policy_gate.to_deception_gate(day_type([session_start])[0])."""
        g = DeceptionGate(alpha_noise=self.cfg.alpha_eff(), alpha_full=self.cfg.alpha_eff() * self.cfg.alpha_full_factor,
                          nonclinical_groups=tuple(self.cfg.nonclinical_groups))
        g.tau_noise, g.tau_full = self.pooled
        g.n_cal = self.n_total
        g.group_tau = {grp: {"noise": c["noise"], "full": c["full"], "n": c["n"]}
                       for (grp, d), c in self.cell_tau.items() if d == daytype}
        return g

    def summary(self) -> dict:
        def f(x):
            return None if not np.isfinite(x) else float(x)
        return {"fitted_at": str(self.fitted_at), "window": [str(x) for x in self.window], "n_total": self.n_total,
                "n_role": self.n_role, "grouping": self.cfg.grouping, "alpha_noise": self.cfg.alpha_noise,
                "alpha_eff": self.cfg.alpha_eff(), "roles_off": self.roles_off(), "pooled": [f(self.pooled[0]), f(self.pooled[1])],
                "cells": {f"{g}|{d}": {"noise": f(c["noise"]), "full": f(c["full"]), "n": c["n"], "source": c["source"]}
                          for (g, d), c in sorted(self.cell_tau.items())}}


def min_sessions(alpha: float) -> int:
    """Smallest calibration size with a finite conformal threshold at level alpha: ceil(1/alpha) - 1."""
    return math.ceil(1.0 / alpha) - 1


def _two_level(scores: np.ndarray, a_noise: float, a_full: float) -> tuple[float, float]:
    tn = conformal_threshold(scores, a_noise)
    return tn, max(conformal_threshold(scores, a_full), tn)


def fit_policy_gate(starts, session_max, groups, now, cfg: PolicyConfig = PolicyConfig(), is_legit=None,
                    trained_on=None) -> PolicyGate:
    """Fit the gate on a rolling window of LEGITIMATE sessions ending at `now`.

    starts       session start times; session_max whole-session maximum risk; groups the role of each session.
    is_legit     optional boolean mask (True = verified/assumed legitimate); sessions marked False are dropped.
    trained_on   optional boolean mask of sessions the detector was trained on; they are dropped (their scores are
                 optimistic and would make tau too low).
    Raises InsufficientCalibrationError if the window is shorter than cfg.min_window_days of data, or holds
    fewer than the minimum total sessions; nothing is returned in that case (keep the previous gate)."""
    cfg.validate()
    starts = _to_dt64(starts)
    m = np.asarray(session_max, dtype=float)
    g = np.asarray(groups).astype(str)
    keep = select_window(starts, now, cfg.window_days) & np.isfinite(m)
    if is_legit is not None:
        keep &= np.asarray(is_legit, dtype=bool)
    if trained_on is not None:
        keep &= ~np.asarray(trained_on, dtype=bool)
    a_eff = cfg.alpha_eff()
    need = cfg.min_total_sessions or min_sessions(a_eff)
    n = int(keep.sum())
    if n < need:
        raise InsufficientCalibrationError(f"{n} legitimate sessions in the last {cfg.window_days:g} days; need >= {need} "
                                           f"for alpha_eff={a_eff:g}")
    span = window_span_days(starts, keep)
    # the span of sessions that exist is what matters: a window that only reaches back a few days has not
    # seen the weekly cycle (the cause of the excess).  Tolerance: one day short of the minimum is accepted
    # because session starts never reach exactly the window edge.
    if span < cfg.min_window_days - 1.0:
        raise InsufficientCalibrationError(f"calibration sessions span {span:.1f} days; need >= {cfg.min_window_days:g} "
                                           f"so that every day of the week is represented")
    if cfg.grouping == "role_daytype" and len(covered_daytypes(starts, mask=keep)) < len(DAYTYPES):
        raise InsufficientCalibrationError("the window does not contain both weekday and off-hours sessions")
    dt = day_type(starts)
    a_full = a_eff * cfg.alpha_full_factor
    need_cell = min_sessions(a_eff)
    gate = PolicyGate(cfg=cfg, fitted_at=now, window=(starts[keep].min(), starts[keep].max()), n_total=n,
                      pooled=_two_level(m[keep], a_eff, a_full))
    for role in sorted(np.unique(g[keep])):
        if role in cfg.nonclinical_groups:
            continue
        rm = keep & (g == role)
        n_role = int(rm.sum())
        gate.n_role[role] = n_role
        role_tau = _two_level(m[rm], a_eff, a_full) if n_role >= need_cell else (float("inf"), float("inf"))
        for d in DAYTYPES:
            cm = rm & (dt == d)
            nc = int(cm.sum())
            if cfg.grouping == "role_daytype" and nc >= need_cell:
                tn, tf = _two_level(m[cm], a_eff, a_full)
                gate.cell_tau[(role, d)] = {"noise": tn, "full": tf, "n": nc, "source": "cell"}
            else:
                src = "role" if n_role >= need_cell else "off"
                gate.cell_tau[(role, d)] = {"noise": role_tau[0], "full": role_tau[1], "n": n_role, "source": src}
    return gate


def calibration_requirement(alpha: float, margin: float = 0.7, grouping: str = "role_daytype",
                            sessions_per_week: dict | None = None, daytype_share: dict | None = None) -> dict:
    """What the policy costs in data. Per cell the minimum is ceil(1/alpha_eff) - 1 sessions; if
    sessions_per_week (role -> legitimate sessions per week) is given, also the weeks of history each role needs
    to reach it (a role with weeks > window_days/7 will be on the role-level or off)."""
    a_eff = alpha * margin
    k = min_sessions(a_eff)
    out = {"alpha": alpha, "alpha_eff": a_eff, "min_sessions_per_cell": k, "min_weeks_by_role": {}}
    for r, spw in (sessions_per_week or {}).items():
        share = 1.0 if grouping == "role" else min((daytype_share or {}).get(r, 0.5), 1.0)
        out["min_weeks_by_role"][r] = float(k / max(spw * share, 1e-9))
    return out

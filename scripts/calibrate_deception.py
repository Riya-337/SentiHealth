#!/usr/bin/env python3
"""
calibrate_deception.py — fit Mirage's deception gate from this installation's own legitimate traffic.

Reads logs/threat_log.json, groups entries into sessions (same IP, gap <= 30 min), keeps sessions that
are known to be legitimate (no High tier, never blocked/confirmed, and not labelled 'attack' by an
analyst; sessions an analyst labelled 'benign' are always kept), and fits the split-conformal gate on
their maximum risk score. Writes models/deception_gate.json, which deception/mirage.py uses.

    python3 scripts/calibrate_deception.py --alpha-noise 0.01 --alpha-full 0.002 [--days 14]
    python3 scripts/calibrate_deception.py --check     # realised rate on recent verified-legit sessions

The requested alphas are multiplied by --margin (default 0.7); the file records the effective alphas.
With too few legitimate sessions for the requested alpha the threshold is infinite and Mirage never
deceives (fail-safe). The bound needs about 1/alpha sessions per role.

Score and small groups (evaluation/GATE_SCORE_FIX.md). The raw score is coarse: most legitimate sessions tie at
the Low-band floor. Where the threat log carries the Isolation-Forest `anomaly_score` and models/iforest.pkl is
available, the gate is fitted on the tie-broken score raw + 0.01 x anomaly_unit(anomaly) (--no-tiebreak turns it off;
the gate file records the function so deception/mirage.py applies the same one). A role with fewer than
ceil(1/alpha) legitimate sessions uses the pooled threshold instead of infinity (--no-fallback restores +inf); that
bounds the pooled rate, not the small role's own rate, and the output lists those roles. Sessions that only reached the
High tier are kept in the calibration set (--exclude-high restores dropping them; see load_sessions).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for p in (_ROOT, os.path.join(_ROOT, "ml")):
    if p not in sys.path:
        sys.path.insert(0, p)
from _paths import MODELS_DIR, THREAT_LOG, RETRAINING_QUEUE  # noqa: E402
from safe_deception import (TIEBREAK_WEIGHT, DeceptionGate, anomaly_unit, monitor, sessionize,  # noqa: E402
                            tiebreak_score)

GATE_PATH = os.path.join(MODELS_DIR, "deception_gate.json")
CONFIRMED = {"forensics_generated", "auto-locked", "blocked"}


def iforest_thresholds() -> dict | None:
    """The fixed false-alarm thresholds stored with the Isolation Forest (None if unavailable)."""
    try:
        from model_integrity import verified_pickle_load
        th = verified_pickle_load(os.path.join(MODELS_DIR, "iforest.pkl")).get("thresholds", {})
        keys = ("fpr_10pct", "fpr_5pct", "fpr_1pct", "fpr_0p5pct")
        return {k: float(th[k]) for k in keys} if all(k in th for k in keys) else None
    except Exception:
        return None


def load_sessions(days: int, tiebreak: dict | None = None, exclude_high: bool = False) -> pd.DataFrame:
    rows = []
    if os.path.exists(THREAT_LOG):
        with open(THREAT_LOG, encoding="utf-8") as f:
            for line in f:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    if not rows:
        return pd.DataFrame()
    d = pd.DataFrame(rows)
    d["ts"] = pd.to_datetime(d["timestamp"], utc=True, errors="coerce", format="ISO8601")
    d = d[d["ts"] >= datetime.now(timezone.utc) - timedelta(days=days)].dropna(subset=["ts"])
    d = d.rename(columns={"ip": "entity"}).sort_values(["entity", "ts"]).reset_index(drop=True)
    d["sess"] = sessionize(d)
    if tiebreak and "anomaly_score" in d:
        # events without an anomaly score count as anomaly 0, the same as DeceptionGate.event_score at decision time
        a = pd.to_numeric(d["anomaly_score"], errors="coerce")
        u = np.where(a.isna(), 0.0, anomaly_unit(a.fillna(0.0).to_numpy(), tiebreak["thresholds"]))
        d["score"] = tiebreak_score(d["score"].to_numpy(float), u, tiebreak.get("weight", TIEBREAK_WEIGHT))
    labels = {}
    if os.path.exists(RETRAINING_QUEUE):
        try:
            for e in json.load(open(RETRAINING_QUEUE)):
                if e.get("source") == "dashboard":
                    labels[e.get("ip")] = e.get("label")
        except (json.JSONDecodeError, OSError):
            pass
    s = d.groupby("sess").agg(entity=("entity", "first"), m=("score", "max"), high=("tier", lambda x: (x == "High").any()),
                              confirmed=("action", lambda x: bool(set(x) & CONFIRMED)),
                              group=("role", "first") if "role" in d else ("entity", lambda x: "unauthenticated"))
    s["label"] = s["entity"].map(labels)
    # Sessions that merely reached the High tier stay in the calibration set unless exclude_high: removing them lowers the
    # threshold, and on a continuous score the false-deception rate then exceeds alpha by about their share (GATE_SCORE_FIX.md:
    # 1.8 % against alpha 1 %). Keeping an undetected attacker in the set is the conservative direction (docs/theory.md).
    ok = (s["label"] != "attack") & ~s["confirmed"]
    if exclude_high:
        ok &= ~s["high"]
    s["legit"] = (s["label"] == "benign") | ok
    return s


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--alpha-noise", type=float, default=0.01)
    ap.add_argument("--alpha-full", type=float, default=0.002)
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--margin", type=float, default=0.7,
                    help="safety margin on alpha (alpha_eff = alpha * margin). evaluation/GATE_RECALIBRATION.md: sessions "
                         "outside the calibration mix (weekend, off-hours) are deceived more often than alpha; a margin of 0.7 "
                         "brought every well-populated group back under alpha. 1.0 turns it off.")
    ap.add_argument("--no-tiebreak", action="store_true", help="fit on the raw threat_log score (old behaviour)")
    ap.add_argument("--no-fallback", action="store_true", help="a role with too few sessions gets +inf (gate off) instead of the pooled threshold")
    ap.add_argument("--exclude-high", action="store_true",
                    help="drop sessions that reached the High tier from the calibration set (old behaviour; makes the realised "
                         "rate exceed alpha by about the share of legitimate sessions that reach High)")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    tiebreak = None
    if a.check and os.path.exists(GATE_PATH):
        tiebreak = DeceptionGate.from_json(open(GATE_PATH).read()).tiebreak
    elif not a.check and not a.no_tiebreak:
        th = iforest_thresholds()
        tiebreak = {"weight": TIEBREAK_WEIGHT, "thresholds": th} if th else None
        if tiebreak is None:
            print("note: Isolation-Forest thresholds unavailable; fitting on the raw score")
    s = load_sessions(a.days, tiebreak, a.exclude_high)
    if s.empty:
        print("no sessions in the threat log yet; Mirage stays fail-safe (no gate file means no decoys)")
        return 0
    legit = s[s.legit]
    if a.check:
        if not os.path.exists(GATE_PATH):
            print("no gate fitted yet")
            return 0
        gate = DeceptionGate.from_json(open(GATE_PATH).read())
        ever = np.array([m > gate.thresholds(g if gate.group_tau else None)[0] for m, g in zip(legit.m, legit.group)])
        rep = monitor(ever, gate.alpha_noise)
        print(json.dumps(rep, indent=2))
        return 2 if rep["violated"] else 0
    a.alpha_noise, a.alpha_full = a.alpha_noise * a.margin, a.alpha_full * a.margin
    gate = DeceptionGate(alpha_noise=a.alpha_noise, alpha_full=a.alpha_full, tiebreak=tiebreak)
    gate.fit(legit.m.to_numpy(), legit.group.to_numpy(), pooled_fallback=not a.no_fallback)
    os.makedirs(MODELS_DIR, exist_ok=True)
    payload = json.loads(gate.to_json())
    payload.update({"score": "threat_log.score" + (" + tie-break" if tiebreak else "") + " (session maximum)", "fitted_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "window_days": a.days, "n_legit_sessions": int(len(legit))})
    with open(GATE_PATH, "w") as f:
        json.dump(payload, f, indent=2)
    print(f"fitted on {len(legit)} legitimate sessions: tau_noise={gate.tau_noise} tau_full={gate.tau_full} -> {GATE_PATH}")
    if gate.fallback_groups():
        print(f"note: roles on the pooled threshold (too few sessions; only the pooled rate is bounded): {', '.join(gate.fallback_groups())}")
    if gate.groups_off():
        print(f"note: roles with the gate off (threshold infinite): {', '.join(gate.groups_off())}")
    if not np.isfinite(gate.tau_noise):
        print(f"note: need about {int(np.ceil(1 / a.alpha_noise))} legitimate sessions for alpha={a.alpha_noise}; Mirage will not deceive until then")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

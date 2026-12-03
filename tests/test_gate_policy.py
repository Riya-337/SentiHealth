"""ml/gate_policy.py: day types, rolling window selection, fallback rules, refusal to calibrate on thin or
partial-week data, the recalibration schedule, and the conversion to DeceptionGate."""
import os
import sys
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (_ROOT, os.path.join(_ROOT, "ml")):
    if p not in sys.path:
        sys.path.insert(0, p)
from gate_policy import (OFFHOURS, WEEKDAY, InsufficientCalibrationError, PolicyConfig, calibration_requirement,  # noqa: E402
                         day_type, fit_policy_gate, min_sessions, recalibration_due, select_window, window_span_days)
from safe_deception import conformal_threshold  # noqa: E402

MON = datetime(2025, 3, 3, tzinfo=timezone.utc)          # a Monday


def _sessions(n_per_day, days, rng, roles=("nurse", "doctor"), shift_off=0.0):
    """n_per_day sessions per role per day over `days` days from MON; weekend/off-hours scores are higher."""
    starts, mx, grp = [], [], []
    for d in range(days):
        for r in roles:
            for i in range(n_per_day):
                hr = rng.integers(0, 24)
                t = MON + timedelta(days=d, hours=int(hr), minutes=int(rng.integers(0, 60)))
                starts.append(t)
                off = (t.weekday() >= 5) or hr < 7 or hr >= 19
                mx.append(rng.gamma(2.0, 1.0) + (1.0 if off else 0.0))
                grp.append(r)
    return np.array(starts, dtype=object), np.array(mx), np.array(grp)


def test_day_type_weekday_weekend_and_hours():
    t = [MON + timedelta(hours=10), MON + timedelta(hours=19), MON + timedelta(hours=6, minutes=59),
         MON + timedelta(days=5, hours=10), MON + timedelta(days=4, hours=18, minutes=59)]
    assert list(day_type(t)) == [WEEKDAY, OFFHOURS, OFFHOURS, OFFHOURS, WEEKDAY]
    assert str(day_type(MON + timedelta(hours=10))) == WEEKDAY            # a single datetime works too


def test_day_type_accepts_naive_and_aware_equally():
    aware = MON + timedelta(days=6, hours=12)
    assert day_type([aware])[0] == day_type([aware.replace(tzinfo=None)])[0] == OFFHOURS


def test_select_window_is_half_open_and_recent():
    starts = [MON + timedelta(days=d) for d in range(10)]
    now = MON + timedelta(days=10)
    m = select_window(starts, now, 7)
    assert m.sum() == 7 and not m[2] and m[3] and m[9]


def test_min_sessions_matches_conformal_finiteness():
    for a in (0.01, 0.05, 0.007):
        k = min_sessions(a)
        assert np.isfinite(conformal_threshold(np.arange(float(k)), a))
        assert np.isinf(conformal_threshold(np.arange(float(k - 1)), a))


def test_fit_uses_only_the_window_and_matches_conformal_threshold():
    rng = np.random.default_rng(0)
    starts, mx, grp = _sessions(30, 28, rng)
    now = MON + timedelta(days=28)
    cfg = PolicyConfig(alpha_noise=0.05, margin=1.0, window_days=14, grouping="role")
    gate = fit_policy_gate(starts, mx, grp, now, cfg)
    win = select_window(starts, now, 14) & (grp == "nurse")
    assert gate.thresholds("nurse")[0] == pytest.approx(conformal_threshold(mx[win], 0.05))
    assert gate.thresholds("nurse", OFFHOURS) == gate.thresholds("nurse", WEEKDAY)     # role-level grouping
    assert gate.n_total == int(select_window(starts, now, 14).sum())


def test_margin_makes_threshold_no_lower():
    rng = np.random.default_rng(1)
    starts, mx, grp = _sessions(60, 14, rng)
    now = MON + timedelta(days=14)
    g1 = fit_policy_gate(starts, mx, grp, now, PolicyConfig(alpha_noise=0.05, margin=1.0, grouping="role"))
    g7 = fit_policy_gate(starts, mx, grp, now, PolicyConfig(alpha_noise=0.05, margin=0.6, grouping="role"))
    assert g7.thresholds("nurse")[0] >= g1.thresholds("nurse")[0]


def test_daytype_cells_get_their_own_threshold_off_hours_higher():
    rng = np.random.default_rng(2)
    starts, mx, grp = _sessions(80, 14, rng)
    now = MON + timedelta(days=14)
    gate = fit_policy_gate(starts, mx, grp, now, PolicyConfig(alpha_noise=0.05, margin=1.0, grouping="role_daytype"))
    assert gate.cell_tau[("nurse", OFFHOURS)]["source"] == "cell"
    assert gate.thresholds("nurse", OFFHOURS)[0] > gate.thresholds("nurse", WEEKDAY)[0]


def test_small_cell_falls_back_to_role_and_small_role_is_off():
    rng = np.random.default_rng(3)
    starts, mx, grp = _sessions(40, 14, rng, roles=("nurse",))
    # a rare role: 30 sessions in the window (>= 19 needed at alpha 5 % for the role, but only few per day-type cell)
    extra_t = np.array([MON + timedelta(days=int(d), hours=10) for d in range(7, 13)] * 2, dtype=object)  # weekdays only
    extra_t = np.concatenate([extra_t, np.array([MON + timedelta(days=5, hours=10)], dtype=object)])
    extra_m = rng.gamma(2, 1, len(extra_t))
    tiny_t = np.array([MON + timedelta(days=8, hours=10)] * 5, dtype=object)
    starts = np.concatenate([starts, extra_t, tiny_t])
    mx = np.concatenate([mx, extra_m, rng.gamma(2, 1, 5)])
    grp = np.concatenate([grp, ["admin"] * len(extra_t), ["it_staff"] * 5])
    now = MON + timedelta(days=14)
    gate = fit_policy_gate(starts, mx, grp, now, PolicyConfig(alpha_noise=0.1, margin=1.0, grouping="role_daytype"))
    need = min_sessions(0.1)                                      # 9
    assert gate.cell_tau[("admin", OFFHOURS)]["n"] >= need       # fell back to the role-level count
    assert gate.cell_tau[("admin", OFFHOURS)]["source"] == "role"
    assert np.isinf(gate.thresholds("it_staff", WEEKDAY)[0]) and "it_staff" in gate.roles_off()
    assert np.isinf(gate.thresholds("never_seen_role")[0])


def test_nonclinical_group_uses_pooled_threshold():
    rng = np.random.default_rng(4)
    starts, mx, grp = _sessions(50, 14, rng)
    now = MON + timedelta(days=14)
    gate = fit_policy_gate(starts, mx, grp, now, PolicyConfig(alpha_noise=0.05, margin=1.0))
    assert gate.thresholds("unauthenticated") == gate.pooled and np.isfinite(gate.pooled[0])


def test_refuses_too_few_sessions():
    rng = np.random.default_rng(5)
    starts, mx, grp = _sessions(2, 14, rng)               # 56 sessions in 14 days
    with pytest.raises(InsufficientCalibrationError):
        fit_policy_gate(starts, mx, grp, MON + timedelta(days=14), PolicyConfig(alpha_noise=0.01, margin=0.7))


def test_refuses_window_shorter_than_a_week():
    """The cause of the excess: a window of Mon-Thu only has not seen the weekly cycle."""
    rng = np.random.default_rng(6)
    starts, mx, grp = _sessions(300, 4, rng)              # Mon-Thu only, plenty of sessions
    with pytest.raises(InsufficientCalibrationError, match="span"):
        fit_policy_gate(starts, mx, grp, MON + timedelta(days=4), PolicyConfig(alpha_noise=0.05, margin=1.0, window_days=14))


def test_refuses_when_weekday_or_offhours_missing_for_daytype_grouping():
    rng = np.random.default_rng(7)
    starts = np.array([MON + timedelta(days=d, hours=10) for d in range(8) for _ in range(40)], dtype=object)
    starts = np.array([s for s in starts if s.weekday() < 5], dtype=object)   # daytime weekdays only
    starts = np.concatenate([starts, [MON + timedelta(days=7, hours=11)] * 2])
    mx = rng.gamma(2, 1, len(starts))
    grp = np.array(["nurse"] * len(starts))
    # span ok (8 days) but no off-hours sessions at all
    with pytest.raises(InsufficientCalibrationError, match="off-hours"):
        fit_policy_gate(starts, mx, grp, MON + timedelta(days=9), PolicyConfig(alpha_noise=0.1, margin=1.0, grouping="role_daytype"))


def test_drops_attack_and_trained_on_sessions():
    rng = np.random.default_rng(8)
    starts, mx, grp = _sessions(60, 14, rng)
    now = MON + timedelta(days=14)
    cfg = PolicyConfig(alpha_noise=0.05, margin=1.0, grouping="role")
    legit = np.ones(len(mx), bool)
    legit[::7] = False
    mx2 = mx.copy()
    mx2[~legit] = 1e6                                      # attacks with huge scores must not move tau
    g = fit_policy_gate(starts, mx2, grp, now, cfg, is_legit=legit)
    assert g.thresholds("nurse")[0] < 1e5
    trained = np.zeros(len(mx), bool)
    trained[:50] = True
    g2 = fit_policy_gate(starts, mx, grp, now, cfg, trained_on=trained)
    assert g2.n_total < fit_policy_gate(starts, mx, grp, now, cfg).n_total


def test_recalibration_schedule_and_monitor_trigger():
    cfg = PolicyConfig(alpha_noise=0.01, recalibrate_every_days=7)
    assert recalibration_due(None, MON)["reason"] == "never_fitted"
    assert recalibration_due(MON, MON + timedelta(days=3), cfg)["due"] is False
    assert recalibration_due(MON, MON + timedelta(days=7), cfg)["reason"] == "schedule"
    bad = np.zeros(1000, bool)
    bad[:60] = True                                        # 6 % realised vs alpha 1 %
    r = recalibration_due(MON, MON + timedelta(days=2), cfg, bad)
    assert r["due"] and r["reason"] == "realised_rate_above_alpha"
    ok = np.zeros(1000, bool)
    ok[:8] = True
    assert recalibration_due(MON, MON + timedelta(days=2), cfg, ok)["due"] is False


def test_to_deception_gate_gives_same_decisions():
    rng = np.random.default_rng(9)
    starts, mx, grp = _sessions(80, 14, rng)
    now = MON + timedelta(days=14)
    pg = fit_policy_gate(starts, mx, grp, now, PolicyConfig(alpha_noise=0.05, margin=1.0))
    for dtp in (WEEKDAY, OFFHOURS):
        dg = pg.to_deception_gate(dtp)
        for role in ("nurse", "doctor"):
            assert dg.thresholds(role) == pg.thresholds(role, dtp)
            for v in (0.5, 3.0, 8.0):
                assert dg.level(v, role) == pg.level(v, role, dtp)
        assert dg.thresholds("ghost_role") == (float("inf"), float("inf"))


def test_window_span_and_requirement_helpers():
    t = [MON, MON + timedelta(days=6)]
    assert window_span_days(t) == pytest.approx(6.0)
    r = calibration_requirement(0.01, 0.7, sessions_per_week={"nurse": 1200, "admin": 250}, daytype_share={"admin": 0.3})
    assert r["min_sessions_per_cell"] == min_sessions(0.007) == 142
    assert r["min_weeks_by_role"]["admin"] > r["min_weeks_by_role"]["nurse"]


def test_config_validation():
    with pytest.raises(ValueError):
        PolicyConfig(margin=1.5).validate()
    with pytest.raises(ValueError):
        PolicyConfig(window_days=3, min_window_days=7).validate()
    with pytest.raises(ValueError):
        PolicyConfig(grouping="x").validate()

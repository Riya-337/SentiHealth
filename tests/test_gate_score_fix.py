"""Tie-broken gate score and pooled fallback for small roles (evaluation/GATE_SCORE_FIX.md)."""
import json
import math
import os
import sys

import numpy as np
import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (_ROOT, os.path.join(_ROOT, "ml")):
    if p not in sys.path:
        sys.path.insert(0, p)
from safe_deception import (TIEBREAK_WEIGHT, DeceptionGate, anomaly_unit, conformal_threshold,  # noqa: E402
                            min_group_sessions, tiebreak_score)

IFOREST_TH = {"fpr_10pct": 0.55, "fpr_5pct": 0.58, "fpr_1pct": 0.63, "fpr_0p5pct": 0.66}


def test_anomaly_unit_is_monotone_and_hits_the_stored_quantiles():
    s = np.linspace(0.2, 0.9, 200)
    u = anomaly_unit(s, IFOREST_TH)
    assert np.all(np.diff(u) >= 0) and u.min() >= 0 and u.max() <= 1
    assert anomaly_unit(0.55, IFOREST_TH) == pytest.approx(0.90)
    assert anomaly_unit(0.63, IFOREST_TH) == pytest.approx(0.99)


def test_tiebreak_orders_ties_but_never_reorders_tier_bands():
    # same coarse score, different anomaly: the more anomalous event ranks higher
    assert tiebreak_score(0.01, 0.9) > tiebreak_score(0.01, 0.1)
    # top of the Low band (0.44) plus the largest tie-break stays below the Medium floor (0.46)
    assert tiebreak_score(0.44, 1.0) < 0.46
    assert tiebreak_score(np.array([0.0, 0.5]), np.array([2.0, -1.0])).tolist() == [TIEBREAK_WEIGHT, 0.5]   # anomaly clipped to [0, 1]


def _sessions(rng, n):
    """Coarse score (85 % exactly 0) + an independent fixed anomaly score in [0, 1]."""
    coarse = np.where(rng.random(n) < 0.85, 0.0, rng.random(n) * 0.5)
    return coarse, rng.random(n)


def test_tiebreak_keeps_the_conformal_bound_and_makes_the_threshold_informative():
    rng = np.random.default_rng(0)
    alpha, n_cal, n_new = 0.05, 400, 40000
    c_cal, a_cal = _sessions(rng, n_cal)
    c_new, a_new = _sessions(rng, n_new)
    raw_tau = conformal_threshold(c_cal, alpha)
    tb_tau = conformal_threshold(tiebreak_score(c_cal, a_cal), alpha)
    # coarse: the threshold falls on a tie and "score > tau" then means "any positive score"
    assert np.mean(c_cal == 0) > 0.8
    # tie-broken: the realised legitimate rate stays within alpha (up to Monte-Carlo noise) and is not far below it
    rate = np.mean(tiebreak_score(c_new, a_new) > tb_tau)
    assert rate <= alpha + 0.01
    assert rate >= alpha / 3
    # with ties, the old rate is whatever mass sits above the tie value (here well below alpha: the budget is wasted)
    assert np.mean(c_new > raw_tau) <= alpha + 0.01


def test_single_threshold_is_finite_at_alpha_1pct_where_ties_made_it_unusable():
    rng = np.random.default_rng(1)
    c = np.r_[np.zeros(295), np.ones(5)]                 # 98.3 % at the floor, the rest at 1.0 (the case found in the study)
    a = rng.random(300)
    assert conformal_threshold(c, 0.01) == 1.0           # gate cannot fire: even a score of 1.0 does not exceed tau
    assert not (1.0 > conformal_threshold(c, 0.01))
    assert tiebreak_score(1.0, 1.0) > conformal_threshold(tiebreak_score(c, a), 0.01)   # a very anomalous 1.0 now does


def test_default_fit_is_unchanged_small_group_gets_infinity():
    rng = np.random.default_rng(2)
    cal = rng.random(250)
    grp = np.array(["big"] * 200 + ["small"] * 50)
    g = DeceptionGate(alpha_noise=0.05, alpha_full=0.01).fit(cal, grp)
    assert not g.pooled_fallback and np.isinf(g.thresholds("small")[1]) and np.isfinite(g.thresholds("big")[0])
    assert g.groups_off() == [] or "small" in g.groups_off()
    assert g.fallback_groups() == []


def test_pooled_fallback_small_group_uses_pooled_threshold_large_group_keeps_own():
    rng = np.random.default_rng(3)
    cal = np.r_[rng.random(300), rng.random(30) + 1.0]            # "small" scores higher than the pool
    grp = np.array(["big"] * 300 + ["small"] * 30)
    a_n, a_f = 0.05, 0.01
    g = DeceptionGate(alpha_noise=a_n, alpha_full=a_f).fit(cal, grp, pooled_fallback=True)
    assert min_group_sessions(a_n) == math.ceil(1 / a_n) == 20 and min_group_sessions(a_f) == 100
    # noise level (needs 20): small has 30 -> own threshold; full level (needs 100): fallback to the pooled one
    assert g.group_tau["small"]["own_noise"] and not g.group_tau["small"]["own_full"]
    assert g.thresholds("small")[0] == conformal_threshold(cal[grp == "small"], a_n)
    assert g.thresholds("small")[1] == max(g.tau_full, g.thresholds("small")[0])
    assert g.thresholds("big")[0] == conformal_threshold(cal[grp == "big"], a_n)
    g2 = DeceptionGate(alpha_noise=0.01, alpha_full=0.002).fit(cal, grp, pooled_fallback=True)
    assert g2.fallback_groups() == ["small"] and g2.thresholds("small") == (g2.tau_noise, g2.tau_full)
    assert np.isfinite(g2.thresholds("small")[0]) and g2.groups_off() == []
    # the old behaviour for the same data: off
    g3 = DeceptionGate(alpha_noise=0.01, alpha_full=0.002).fit(cal, grp)
    assert np.isinf(g3.thresholds("small")[0]) and g3.groups_off() == ["small"]


def test_pooled_fallback_bounds_only_the_pooled_rate_known_gap():
    """test_known_gap: a fallback group that scores higher than the pool is deceived above alpha; only the
    pooled (marginal) rate is bounded. This is the honest limit stated in DeceptionGate.fit."""
    rng = np.random.default_rng(4)
    alpha = 0.05
    cal = np.r_[rng.random(600), rng.random(10) + 0.5]
    grp = np.array(["big"] * 600 + ["small"] * 10)
    g = DeceptionGate(alpha_noise=alpha, alpha_full=alpha / 5).fit(cal, grp, pooled_fallback=True)
    assert "small" in g.fallback_groups()
    new_small = rng.random(20000) + 0.5
    new_big = rng.random(20000)
    assert np.mean(new_small > g.thresholds("small")[0]) > alpha            # group-conditional bound is lost
    pooled = np.r_[new_big, new_small[:int(20000 * 10 / 600)]]
    assert np.mean(pooled > g.tau_noise) <= alpha + 0.01                    # marginal bound for the pool holds


def test_json_roundtrip_and_legacy_files():
    cal = np.random.default_rng(5).random(300)
    grp = np.array(["a"] * 200 + ["b"] * 100)
    g = DeceptionGate(alpha_noise=0.05, alpha_full=0.01, tiebreak={"weight": 0.01, "thresholds": IFOREST_TH}).fit(cal, grp, pooled_fallback=True)
    r = DeceptionGate.from_json(g.to_json())
    assert r.tiebreak == g.tiebreak and r.pooled_fallback and r.group_tau == g.group_tau
    legacy = json.loads(g.to_json())
    for k in ("pooled_fallback", "tiebreak"):
        legacy.pop(k)
    for v in legacy["group_tau"].values():
        v.pop("own_noise"), v.pop("own_full")
    old = DeceptionGate.from_json(json.dumps(legacy))
    assert old.tiebreak is None and not old.pooled_fallback
    assert old.thresholds("a") == g.thresholds("a")


def test_event_score_failsafe_without_anomaly():
    g = DeceptionGate(tiebreak={"weight": 0.01, "thresholds": IFOREST_TH})
    assert g.event_score(0.2, None) == 0.2 and g.event_score(0.2, 0.7) > 0.2
    assert DeceptionGate().event_score(0.2, 0.7) == 0.2


def test_mirage_applies_the_tiebreak_and_still_fails_safe(tmp_path, monkeypatch):
    sys.path.insert(0, os.path.join(_ROOT, "deception"))
    import mirage
    monkeypatch.setattr(mirage, "_GATE_PATH", str(tmp_path / "gate.json"))
    mirage._gate_cache.update({"mtime": None, "gate": None})
    mirage._RUNNING_MAX.clear()
    rng = np.random.default_rng(6)
    coarse = np.zeros(500)                                          # every legitimate session ties at 0
    anom = rng.random(500)
    cal = tiebreak_score(coarse, anomaly_unit(0.3 + 0.4 * anom, IFOREST_TH))
    gate = DeceptionGate(alpha_noise=0.1, alpha_full=0.02, tiebreak={"weight": 0.01, "thresholds": IFOREST_TH}).fit(cal)
    (tmp_path / "gate.json").write_text(gate.to_json())
    # a Low-tier event (score 0) with a very high anomaly exceeds the tie-broken threshold; one with low anomaly does not
    assert mirage.decide("a", "Medium", 0.0, source_vlan="external", anomaly_score=0.9).mode != "none"
    assert mirage.decide("b", "Medium", 0.0, source_vlan="external", anomaly_score=0.31).mode == "none"
    assert mirage.decide("c", "Medium", 0.0, source_vlan="external").mode == "none"      # no anomaly score: fail-safe
    assert mirage.decide("d", "High", 0.99, source_vlan="clinical", anomaly_score=0.9).mode == "none"


def _write_log(path, rng, n_nurse=250, n_admin=15):
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    rows = []
    for i in range(n_nurse + n_admin):
        role = "nurse" if i < n_nurse else "admin"
        t0 = now - timedelta(hours=2 + i % 300)
        for k in range(3):
            rows.append({"ip": f"10.0.{i // 250}.{i % 250}", "tier": "Low", "score": 0.01, "action": "resolved", "role": role,
                         "timestamp": (t0 + timedelta(minutes=k)).isoformat(), "anomaly_score": float(0.3 + 0.4 * rng.random())})
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")


def test_calibrate_script_uses_tiebreak_and_pooled_fallback(tmp_path, monkeypatch):
    sys.path.insert(0, os.path.join(_ROOT, "scripts"))
    import calibrate_deception as cd
    _write_log(tmp_path / "threat_log.json", np.random.default_rng(7))
    monkeypatch.setattr(cd, "THREAT_LOG", str(tmp_path / "threat_log.json"))
    monkeypatch.setattr(cd, "RETRAINING_QUEUE", str(tmp_path / "none.json"))
    monkeypatch.setattr(cd, "MODELS_DIR", str(tmp_path))
    monkeypatch.setattr(cd, "GATE_PATH", str(tmp_path / "gate.json"))
    monkeypatch.setattr(cd, "iforest_thresholds", lambda: dict(IFOREST_TH))
    monkeypatch.setattr(sys, "argv", ["calibrate_deception", "--alpha-noise", "0.05", "--alpha-full", "0.05", "--margin", "1.0"])
    assert cd.main() == 0
    g = DeceptionGate.from_json((tmp_path / "gate.json").read_text())
    assert g.tiebreak and g.tiebreak["thresholds"] == IFOREST_TH and g.pooled_fallback
    assert g.fallback_groups() == ["admin"] and np.isfinite(g.thresholds("admin")[0])
    assert 0.01 < g.tau_noise < 0.02                      # a tie-broken threshold, not the 0.01 floor shared by every session
    # --check reads the same score function back and reports a realised rate near alpha
    monkeypatch.setattr(sys, "argv", ["calibrate_deception", "--check"])
    assert cd.main() in (0, 2)
    # the old behaviour is still available
    monkeypatch.setattr(sys, "argv", ["calibrate_deception", "--alpha-noise", "0.05", "--alpha-full", "0.05", "--margin", "1.0",
                                      "--no-tiebreak", "--no-fallback"])
    assert cd.main() == 0
    old = DeceptionGate.from_json((tmp_path / "gate.json").read_text())
    assert old.tiebreak is None and not old.pooled_fallback and old.groups_off() == ["admin"] and old.tau_noise == 0.01


def test_high_tier_sessions_stay_in_calibration_unless_asked(tmp_path, monkeypatch):
    sys.path.insert(0, os.path.join(_ROOT, "scripts"))
    import calibrate_deception as cd
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    rows = [{"ip": "1.1.1.1", "tier": "High", "score": 0.9, "action": "resolved", "timestamp": (now - timedelta(hours=3)).isoformat()},
            {"ip": "2.2.2.2", "tier": "Low", "score": 0.01, "action": "resolved", "timestamp": (now - timedelta(hours=3)).isoformat()},
            {"ip": "3.3.3.3", "tier": "High", "score": 0.9, "action": "auto-locked", "timestamp": (now - timedelta(hours=3)).isoformat()}]
    (tmp_path / "t.json").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    monkeypatch.setattr(cd, "THREAT_LOG", str(tmp_path / "t.json"))
    monkeypatch.setattr(cd, "RETRAINING_QUEUE", str(tmp_path / "none.json"))
    keep = cd.load_sessions(14)
    assert keep.set_index("entity")["legit"].to_dict() == {"1.1.1.1": True, "2.2.2.2": True, "3.3.3.3": False}   # confirmed action: out
    drop = cd.load_sessions(14, exclude_high=True)
    assert drop.set_index("entity")["legit"].to_dict() == {"1.1.1.1": False, "2.2.2.2": True, "3.3.3.3": False}

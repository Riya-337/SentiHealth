"""The conformal deception gate: the bound, the session-level (anytime) property, per-role
thresholds, fail-safe behaviour, contamination, persistence, and Mirage's use of it."""
import json
import os
import sys

import numpy as np
import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (_ROOT, os.path.join(_ROOT, "ml")):
    if p not in sys.path:
        sys.path.insert(0, p)
from safe_deception import (DeceptionGate, clopper_pearson, conformal_pvalue, conformal_threshold,  # noqa: E402
                            group_excess, group_excess_clustered, monitor, np_umbrella_threshold)


def test_marginal_bound_holds_on_exchangeable_data():
    rng = np.random.default_rng(0)
    rates = []
    for _ in range(400):
        cal = rng.gamma(2.0, 1.0, 300)
        new = rng.gamma(2.0, 1.0, 300)
        rates.append(np.mean(new > conformal_threshold(cal, 0.05)))
    assert np.mean(rates) <= 0.05 + 0.004          # expectation <= alpha (small Monte-Carlo slack)
    assert np.mean(rates) >= 0.05 - 1 / 301 - 0.004  # and not wildly conservative


def test_threshold_is_infinite_when_too_few_calibration_points():
    assert conformal_threshold(np.arange(50.0), 0.01) == float("inf")   # needs >= 99 points
    assert np.isfinite(conformal_threshold(np.arange(99.0), 0.01))


def test_session_level_bound_covers_every_event_in_the_session():
    """Calibrating on whole-session maxima bounds 'ever deceived', even though the decision is
    re-taken at every event. Calibrating on per-event scores would not."""
    rng = np.random.default_rng(1)
    def sessions(n, length=40):
        return [rng.normal(0, 1, length) for _ in range(n)]
    cal, test = sessions(1000), sessions(4000)
    alpha = 0.05
    tau_session = conformal_threshold(np.array([s.max() for s in cal]), alpha)
    tau_event = conformal_threshold(np.concatenate(cal), alpha)
    ever_session = np.mean([s.max() > tau_session for s in test])
    ever_event = np.mean([s.max() > tau_event for s in test])
    assert ever_session <= alpha + 0.01
    assert ever_event > 0.5            # per-event calibration deceives most legitimate sessions at some point


def test_mondrian_bound_per_group_and_failsafe_for_unknown_groups():
    rng = np.random.default_rng(2)
    # group B is much "noisier" than A: a pooled threshold over-deceives B
    cal = np.concatenate([rng.normal(0, 1, 2000), rng.normal(1.5, 1, 2000)])
    grp = np.array(["A"] * 2000 + ["B"] * 2000)
    pooled = DeceptionGate(alpha_noise=0.02, alpha_full=0.004).fit(cal)
    mond = DeceptionGate(alpha_noise=0.02, alpha_full=0.004).fit(cal, grp)
    newB = rng.normal(1.5, 1, 20000)
    assert np.mean(newB > pooled.tau_noise) > 0.03          # pooled: group B over its budget
    assert np.mean(newB > mond.thresholds("B")[0]) <= 0.025  # per-group: within budget
    assert mond.thresholds("never-seen-role") == (float("inf"), float("inf"))
    assert mond.level(1e9, "never-seen-role") == "none"
    assert mond.thresholds("unauthenticated") == (pooled.tau_noise, pooled.tau_full)


def test_levels_and_persistence():
    g = DeceptionGate(alpha_noise=0.1, alpha_full=0.01).fit(np.arange(1000.0), np.array(["x"] * 1000))
    tn, tf = g.thresholds("x")
    assert tf >= tn
    assert g.level(tn - 1, "x") == "none" and g.level(tn + 0.5, "x") == "noise_only" and g.level(tf + 1, "x") == "full"
    g2 = DeceptionGate.from_json(g.to_json())
    assert g2.thresholds("x") == (tn, tf) and g2.alpha_full == 0.01


def test_contamination_with_high_scores_is_conservative():
    rng = np.random.default_rng(3)
    legit = rng.normal(0, 1, 2000)
    clean = conformal_threshold(legit, 0.01)
    attacks = clean + rng.exponential(1.0, 100)          # every added score is >= the clean tau
    dirty = conformal_threshold(np.concatenate([legit, attacks]), 0.01)
    assert dirty >= clean


def test_contamination_with_low_scores_can_lower_tau():
    """Undetected attacks score low; mixed into the calibration set they lower tau, so contamination
    is not conservative in general (the counter-example from the research note)."""
    legit = np.arange(1.0, 100.0)                        # 99 points, alpha 0.1 -> tau = 90th smallest = 90
    clean = conformal_threshold(legit, 0.1)
    dirty = conformal_threshold(np.concatenate([legit, np.zeros(10)]), 0.1)
    assert clean == 90.0 and dirty == 89.0


def test_contamination_bound_of_proposition_3():
    """docs/theory.md, Proposition 3(a): m arbitrary calibration values inflate the rate by at most a
    factor 1 + m/(n+1). Worst case: the adversary adds values below every legitimate score."""
    rng = np.random.default_rng(4)
    n, m, alpha = 300, 30, 0.05
    rates = [np.mean(rng.normal(0, 1, 2000) > conformal_threshold(np.concatenate([rng.normal(0, 1, n), np.full(m, -10.0)]), alpha))
             for _ in range(600)]
    bound = alpha * (1 + m / (n + 1))
    assert np.mean(rates) <= bound + 0.003            # Monte-Carlo slack
    assert np.mean(rates) > alpha                      # and the inflation is real, not hypothetical


def test_clustered_excess_does_not_blame_a_role_for_one_user():
    """One user with many deceived sessions makes a session-level test fire for the whole role;
    the user-level (cluster) bootstrap does not, while a role where many users are affected still fires."""
    rng = np.random.default_rng(7)
    users_a = np.repeat([f"a{i}" for i in range(3)], 400)                 # 3 users, one of them drifted
    dec_a = np.concatenate([rng.random(400) < 0.15, rng.random(400) < 0.005, rng.random(400) < 0.005])
    users_b = np.repeat([f"b{i}" for i in range(60)], 40)                 # 60 users, all at 4 %
    dec_b = rng.random(len(users_b)) < 0.04
    users_c = np.repeat([f"c{i}" for i in range(60)], 40)                 # 60 users at alpha
    dec_c = rng.random(len(users_c)) < 0.01
    dec = np.concatenate([dec_a, dec_b, dec_c])
    grp = np.concatenate([np.full(len(dec_a), "A"), np.full(len(dec_b), "B"), np.full(len(dec_c), "C")])
    users = np.concatenate([users_a, users_b, users_c])
    naive = {r["group"] for r in group_excess(dec, grp, 0.01)["groups"] if r["p_holm"] < 0.05}
    clustered = {r["group"] for r in group_excess_clustered(dec, grp, users, 0.01)["groups"] if r["p_holm"] < 0.05}
    assert naive == {"A", "B"} and clustered == {"B"}


def test_np_umbrella_holds_with_high_probability():
    rng = np.random.default_rng(5)
    alpha, delta = 0.05, 0.05
    viol = [np.mean(rng.normal(0, 1, 20000) > np_umbrella_threshold(rng.normal(0, 1, 500), alpha, delta)) > alpha
            for _ in range(300)]
    assert np.mean(viol) <= delta + 0.03                 # P(rate > alpha) <= delta, Monte-Carlo slack
    cal = rng.normal(0, 1, 500)
    assert np_umbrella_threshold(cal, alpha, delta) >= conformal_threshold(cal, alpha)
    assert np_umbrella_threshold(cal[:20], 0.01) == float("inf")


def test_clopper_pearson_and_group_excess():
    lo, hi = clopper_pearson(10, 1000)
    assert lo < 0.01 < hi and abs(lo - 0.0048) < 1e-3 and abs(hi - 0.0183) < 1e-3
    rng = np.random.default_rng(6)
    groups = np.repeat(["a", "b", "c"], 2000)
    deceived = np.concatenate([rng.random(2000) < 0.01, rng.random(2000) < 0.01, rng.random(2000) < 0.05])
    res = group_excess(deceived, groups, alpha=0.01)
    flagged = {r["group"] for r in res["groups"] if r["p_holm"] < 0.05}
    assert flagged == {"c"} and res["n_significant"] == 1 and res["worst"]["group"] == "c"


def test_pvalue_and_monitor():
    cal = np.arange(100.0)
    assert conformal_pvalue(cal, 1000.0) == pytest.approx(1 / 101)
    assert conformal_pvalue(cal, -1.0) == 1.0
    ok = monitor(np.array([True] * 5 + [False] * 995), alpha=0.01)
    bad = monitor(np.array([True] * 40 + [False] * 960), alpha=0.01)
    assert not ok["violated"] and bad["violated"]


def test_mirage_is_failsafe_without_gate_and_uses_running_max(tmp_path, monkeypatch):
    sys.path.insert(0, os.path.join(_ROOT, "deception"))
    import mirage
    monkeypatch.setattr(mirage, "_GATE_PATH", str(tmp_path / "gate.json"))
    mirage._gate_cache.update({"mtime": None, "gate": None})
    mirage._RUNNING_MAX.clear()
    v = mirage.decide("s1", "High", 0.99, source_vlan="external")
    assert v.mode == "none" and "no_calibrated_gate" in v.reason
    gate = DeceptionGate(alpha_noise=0.1, alpha_full=0.02).fit(np.linspace(0, 0.5, 1000))
    (tmp_path / "gate.json").write_text(gate.to_json())
    assert mirage.decide("s2", "Medium", 0.40, source_vlan="external").mode == "none"
    assert mirage.decide("s2", "High", 0.70, source_vlan="external").mode == "full"
    # the running maximum keeps the session deceived even when a later event looks harmless
    assert mirage.decide("s2", "Low", 0.05, source_vlan="external").mode == "full"
    # the clinical-network safety gate still comes first
    assert mirage.decide("s3", "High", 0.99, source_vlan="clinical").mode == "none"


def test_user_budget_caps_each_user_per_window_and_only_removes_deceptions():
    from safe_deception import user_budget
    day = np.timedelta64(1, "D")
    t0 = np.datetime64("2026-01-01")
    users = np.array(["a"] * 6 + ["b"] * 2)
    starts = np.array([t0 + k * day for k in (0, 1, 2, 3, 40, 41)] + [t0, t0 + day])
    deceive = np.array([True, True, True, False, True, True, True, False])
    keep = user_budget(users, starts, deceive, budget=2, window=30 * day)
    assert not (keep & ~deceive).any()                       # never deceives a session the gate did not
    assert keep.tolist() == [True, True, False, False, True, True, True, False]
    assert not user_budget(users, starts, deceive, budget=0).any()

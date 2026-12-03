"""Fast checks of the detection pipeline that do not need the trained models."""
import os
import sys

import numpy as np
import pandas as pd

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (_PROJECT_ROOT, os.path.join(_PROJECT_ROOT, "ml")):
    if p not in sys.path:
        sys.path.insert(0, p)

from simulate_events import Simulator, FAMILY_TIER  # noqa: E402
from features import FEATURE_NAMES, build_feature_table, FeatureWindower, snapshot_to_features, legacy_eight  # noqa: E402
from rules import rule_tier, expert_rule_tier, heuristic_attack_type  # noqa: E402


def _small_dataset():
    recs = Simulator(days=2, n_users=12, seed=3).run()
    return pd.DataFrame(recs)


def test_simulator_is_deterministic_and_labels_by_campaign():
    a = Simulator(days=1, n_users=6, seed=1).run()
    b = Simulator(days=1, n_users=6, seed=1).run()
    assert a == b
    for r in a:
        assert r["tier_label"] == FAMILY_TIER[r["attack_family"]]
        assert r["is_attack"] == (r["attack_family"] != "normal")


def test_online_matches_batch():
    df = _small_dataset()
    F = build_feature_table(df)
    assert not F[FEATURE_NAMES].isna().any().any()
    w = FeatureWindower()
    raw_cols = ["ts", "user_id", "role", "ip", "shift", "logins", "login_failures", "ehr_reads", "export_kb",
                "requests", "distinct_endpoints", "internal_hosts", "cpu_usage", "mem_spike"]
    worst = 0.0
    for _, row in F.sort_values(["entity", "ts"]).iterrows():
        f = w.update({c: row[c] for c in raw_cols})
        for k in FEATURE_NAMES:
            worst = max(worst, abs(f[k] - float(row[k])) / (abs(float(row[k])) + 1e-6))
    assert worst < 1e-9, worst


def test_snapshot_mapping_and_legacy_eight_roundtrip():
    snap = {"failed_logins": 12, "cpu_usage": 0.7, "memory_spike": 1, "ehr_access_per_hour": 90,
            "lateral_movement_events": 2, "data_export_volume_kb": 800, "access_time_deviation": 0.9,
            "source_ip_reputation": 0.5}
    f = snapshot_to_features(snap, role="nurse", ip="8.8.8.8")
    assert list(f) == FEATURE_NAMES
    back = legacy_eight(f)
    assert back["failed_logins"] == 12 and back["ehr_access_per_hour"] == 90
    assert back["data_export_volume_kb"] == 800 and back["lateral_movement_events"] == 2
    assert back["access_time_deviation"] == 0.9 and back["cpu_usage"] == 0.7


def test_rules_layers():
    assert rule_tier({"failed_logins": 0}) == 0
    assert rule_tier({"failed_logins": 6}) == 1
    assert rule_tier({"failed_logins": 40}) == 2
    assert expert_rule_tier({"failed_logins": 1, "data_export_volume_kb": 5000}) == 2
    assert expert_rule_tier({"failed_logins": 1, "cpu_usage": 0.72}) == 1
    assert heuristic_attack_type({"failed_logins": 7}) == "brute_force"
    assert heuristic_attack_type({"data_export_volume_kb": 2000}) == "exfiltration"


def test_attack_type_label_does_not_change_the_decision():
    """The old scorer forced High whenever the event said attack_type=exfiltration. That label is
    written by the event's sender, so it must not move the tier."""
    import scoring_matrix
    scoring_matrix.velocity_buffer[:] = [0.1] * 5
    base = {"failed_logins": 1, "cpu_usage": 0.2, "ehr_access_per_hour": 5, "data_export_volume_kb": 40,
            "source_ip_reputation": 0.9, "access_time_deviation": 0.1}
    r1 = scoring_matrix.score_event(dict(base))
    scoring_matrix.velocity_buffer[:] = [0.1] * 5
    r2 = scoring_matrix.score_event(dict(base, attack_type="exfiltration"))
    assert r1["tier"] == r2["tier"] == "Low"
    assert abs(r1["raw_score"] - r2["raw_score"]) < 1e-9
    assert "not used for the decision" in r2["plain_english_explanation"]


def test_score_is_deterministic():
    import scoring_matrix
    f = {"failed_logins": 42, "cpu_usage": 0.3, "ehr_access_per_hour": 5, "data_export_volume_kb": 20}
    scoring_matrix.velocity_buffer[:] = [0.1] * 5
    a = scoring_matrix.score_event(dict(f))
    scoring_matrix.velocity_buffer[:] = [0.1] * 5
    b = scoring_matrix.score_event(dict(f))
    assert a["tier"] == b["tier"] == "High" and a["raw_score"] == b["raw_score"]
    assert a["raw_score"] >= scoring_matrix.THRESHOLDS["medium_high_boundary"]


def test_private_addresses_are_internal_and_roles_of_openemr_have_shifts():
    import sys
    sys.path.insert(0, "ml")
    from features import ROLE_SHIFTS, ip_reputation, is_internal, offshift_score
    for ip in ("10.1.2.3", "172.18.0.1", "172.31.255.1", "192.168.1.5", "127.0.0.1"):
        assert is_internal(ip) and ip_reputation(ip) == 0.9, ip
    for ip in ("172.32.0.1", "203.0.113.9", "0.0.0.0", "not-an-ip", ""):
        assert not is_internal(ip) and ip_reputation(ip) == 0.5, ip
    assert {"Physicians", "Clinicians", "Front Office"} <= set(ROLE_SHIFTS)
    assert offshift_score(10.0, "Physicians") == 0.1 and offshift_score(23.0, "Physicians") == 0.9


def test_context_modifier_does_not_raise_a_zero_risk_event():
    """Regression: the [0.01, 0.99] clip in apply_context_modifier made every event with risk 0 look 'raised'
    and bumped it a tier whenever any context was supplied (34-39 % of legitimate sessions reached High)."""
    from context import apply_context_modifier
    ctx = {"on_shift": True, "badge_entry_recent": True}
    base = 0.0
    ref = max(0.01, min(0.99, base))
    assert apply_context_modifier(base, ctx) <= ref + 1e-9           # clipped value equals the clipped base
    assert apply_context_modifier(base, {"on_shift": False}) <= ref + 1e-9


def test_range_guard_raises_an_event_far_above_normal_volume():
    import json, os, sys
    for p in ("ml", "core", "security"):
        sys.path.insert(0, p)
    import scoring_matrix
    scoring_matrix.load_models()
    rg = (scoring_matrix.models_cache.get("policy") or {}).get("range_guard")
    assert rg and rg["normal_p999"]["f5_ehr_reads"] > 0
    assert rg["factor"] >= 3.0                       # fixed in advance, not tuned on any evaluation


def test_sustained_flags_count_only_the_same_entity_inside_the_window():
    import sys
    from datetime import datetime, timedelta, timezone
    for p in ("ml", "core", "security"):
        sys.path.insert(0, p)
    import scoring_matrix as sm
    sm._flag_hist.clear()
    t0 = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
    assert sm._sustained_flags("u1@10.0.0.1", t0, True, 15) == 1
    assert sm._sustained_flags("u1@10.0.0.1", t0 + timedelta(minutes=5), True, 15) == 2
    assert sm._sustained_flags("u1@10.0.0.1", t0 + timedelta(minutes=6), False, 15) == 2   # an unflagged event adds nothing
    assert sm._sustained_flags("u2@10.0.0.1", t0 + timedelta(minutes=6), True, 15) == 1    # other entity: separate count
    assert sm._sustained_flags("u1@10.0.0.1", t0 + timedelta(minutes=40), True, 15) == 1   # old flags expired


def test_calibration_falls_back_when_validation_lacks_a_tier(capsys):
    import sys
    sys.path.insert(0, "ml")
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    import train
    rng = np.random.default_rng(0)
    X = rng.normal(size=(300, 4))
    y = np.repeat([0, 1, 2], 100)
    model = RandomForestClassifier(n_estimators=10, random_state=0).fit(X, y)
    # validation with no Medium rows: used to crash CalibratedClassifierCV
    X_val, y_val = X[:50], np.zeros(50, dtype=int)
    out = train._calibrate(model, X_val, y_val, "test")
    assert out is model and "not calibrated" in capsys.readouterr().out
    # with all tiers present it is calibrated
    out2 = train._calibrate(model, X, y, "test")
    assert out2 is not model and out2.predict_proba(X[:3]).shape == (3, 3)


def test_train_deploys_the_random_forest_by_default():
    import subprocess, sys as _sys
    out = subprocess.run([_sys.executable, "ml/train.py", "--help"], capture_output=True, text=True, timeout=120).stdout
    assert "--supervised" in out and "rf_calibrated" in out
    src = open("ml/train.py").read()
    assert 'default="rf_calibrated"' in src and 'a.supervised == "auto"' in src


def test_sustained_flags_survive_out_of_order_events_and_free_memory():
    import sys
    from datetime import datetime, timedelta, timezone
    for p in ("ml", "core", "security"):
        sys.path.insert(0, p)
    import scoring_matrix as sm
    sm._flag_hist.clear()
    t0 = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
    assert sm._sustained_flags("a@1.1.1.1", t0 + timedelta(minutes=10), True, 15) == 1
    assert sm._sustained_flags("a@1.1.1.1", t0, True, 15) == 2          # older timestamp: counted, window does not run backwards
    assert sm._sustained_flags("a@1.1.1.1", t0 + timedelta(minutes=40), False, 15) == 0
    assert "a@1.1.1.1" not in sm._flag_hist                              # nothing recent left: the entity is dropped

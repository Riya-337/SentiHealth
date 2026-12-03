import base64
from datetime import datetime

from openemr_adapter import map_row


def _row(i, event, user="dr.lee", success=1, patient_id=None, comment=""):
    return {"id": i, "date": datetime(2026, 12, 1, 9, 0, i), "event": event, "user": user, "success": success,
            "patient_id": patient_id, "comments": base64.b64encode(comment.encode()).decode()}


def test_maps_openemr_audit_rows_to_sentinel_raw_records():
    last_ip, endpoints, roles = {}, {}, {"dr.lee": "Physicians"}
    fail = map_row(_row(1, "login", success=0, comment="failure: 10.0.0.7. user password incorrect"), last_ip, roles, endpoints)
    assert fail["raw"]["login_failures"] == 1 and fail["source_ip"] == "10.0.0.7" and fail["raw"]["role"] == "Physicians"
    ok = map_row(_row(2, "login", comment="success: 10.0.0.7"), last_ip, roles, endpoints)
    assert ok["raw"]["logins"] == 1 and ok["raw"]["login_failures"] == 0
    view = map_row(_row(3, "view", patient_id=42), last_ip, roles, endpoints)
    assert view["raw"]["ehr_reads"] == 1 and view["source_ip"] == "10.0.0.7"      # IP carried from the login
    req = map_row(_row(4, "http-request-select", comment="/interface/patient_file/summary/demographics.php?set_pid=42"),
                  last_ip, roles, endpoints)
    assert req["raw"]["requests"] == 1 and req["raw"]["distinct_endpoints"] == 1
    assert map_row(_row(5, "patient-record-select", patient_id=42), last_ip, roles, endpoints) is None   # per-SQL rows skipped
    assert map_row(_row(6, "http-request-select", user=""), last_ip, roles, endpoints) is None           # anonymous page loads


def test_cpu_is_carried_into_the_record():
    rec = map_row(_row(1, "view", patient_id=3), {}, {}, {}, cpu=0.42)
    assert rec["raw"]["cpu_usage"] == 0.42


def test_forwarded_address_is_used_only_when_trusted(monkeypatch):
    import openemr_adapter as oa
    text = "success: 172.18.0.1 (10.20.1.11)"
    monkeypatch.setattr(oa, "TRUST_FORWARDED", False)
    last_ip = {}
    assert oa.map_row(_row(1, "login", comment=text), last_ip, {}, {})["source_ip"] == "172.18.0.1"   # a forged header changes nothing
    monkeypatch.setattr(oa, "TRUST_FORWARDED", True)
    last_ip = {}
    assert oa.map_row(_row(2, "login", comment=text), last_ip, {}, {})["source_ip"] == "10.20.1.11"    # behind your own proxy


def test_forwarded_address_must_be_a_real_ip(monkeypatch):
    import openemr_adapter as oa
    monkeypatch.setattr(oa, "TRUST_FORWARDED", True)
    last_ip, roles, endpoints = {}, {}, {}
    oa.map_row(_row(1, "login", user="u1", comment="success: 172.18.0.1 (1.2.3.4.5.6)"), last_ip, roles, endpoints)
    assert last_ip["u1"] == "172.18.0.1"                   # not an address: ignored, the first address counts
    oa.map_row(_row(2, "login", user="u1", comment="success: 172.18.0.1 (10.20.30.40)"), last_ip, roles, endpoints)
    assert last_ip["u1"] == "10.20.30.40"

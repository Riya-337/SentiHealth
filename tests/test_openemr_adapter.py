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

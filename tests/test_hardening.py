"""Tests for the hardening modules: event signing, SQLite sessions, chain anchoring, incidents and
snoozes, response adapters (dry run), drift, and the dashboard's new security behaviour."""
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("", "security", "core", "ml", "api"):
    p = os.path.join(_PROJECT_ROOT, sub) if sub else _PROJECT_ROOT
    if p not in sys.path:
        sys.path.insert(0, p)

from event_signing import sign_event, verify_line, split_line  # noqa: E402
from sessions import SessionStore  # noqa: E402
import anchoring  # noqa: E402
import incidents  # noqa: E402
import response_adapters as ra  # noqa: E402
from drift import compute_drift, training_stats  # noqa: E402


# --------------------------------------------------------------------------- event signing
def test_event_signing_roundtrip_and_tamper():
    key = bytes(range(32))
    line = sign_event({"event_id": "e1", "features": {"failed_logins": 3}}, key)
    ev, status = verify_line(line, key)
    assert status == "ok" and ev["event_id"] == "e1"
    text, sig = split_line(line)
    assert '"failed_logins":3' in text            # compact serialisation
    tampered = text.replace('"failed_logins":3', '"failed_logins":300') + "\tsig=" + sig
    assert verify_line(tampered, key) == (None, "bad_signature")
    ev2, status2 = verify_line(text, key)
    assert status2 == "unsigned" and ev2["event_id"] == "e1"
    assert verify_line("{not json", key) == (None, "malformed")
    _, wrong = verify_line(line, bytes(32))
    assert wrong == "bad_signature"


# --------------------------------------------------------------------------- sessions
def test_sqlite_sessions_expire_and_are_hashed():
    with tempfile.TemporaryDirectory() as d:
        store = SessionStore(os.path.join(d, "app.db"))
        tok = store.create("alice", False)
        assert store.get(tok)["username"] == "alice"
        rows = store._conn.execute("SELECT token_hash FROM sessions").fetchall()
        assert rows and rows[0][0] != tok and len(rows[0][0]) == 64
        assert store.get("nope") is None
        # idle timeout
        store._conn.execute("UPDATE sessions SET last_seen = ?", (time.time() - 3600,))
        store._conn.commit()
        assert store.get(tok) is None
        tok2 = store.create("bob", True)
        store.delete(tok2)
        assert store.get(tok2) is None


# --------------------------------------------------------------------------- anchoring
def test_anchor_detects_rewritten_chain(monkeypatch):
    with tempfile.TemporaryDirectory() as d:
        chain_path = os.path.join(d, "chain.json")
        anchor_path = os.path.join(d, "anchors.jsonl")
        chain = [{"block_index": i, "entry_hash": f"h{i}"} for i in range(3)]
        json.dump(chain, open(chain_path, "w"))
        monkeypatch.setattr(anchoring, "AUDIT_CHAIN", chain_path)
        rec = anchoring.anchor_now("t", anchor_path)
        assert rec["block_index"] == 2 and rec["entry_hash"] == "h2"
        assert anchoring.verify_anchors(anchor_path)["ok"]
        chain[2]["entry_hash"] = "rewritten"
        json.dump(chain, open(chain_path, "w"))
        rep = anchoring.verify_anchors(anchor_path)
        assert not rep["ok"] and "differs" in rep["mismatches"][0]["problem"]
        json.dump(chain[:1], open(chain_path, "w"))
        assert "shorter" in anchoring.verify_anchors(anchor_path)["mismatches"][0]["problem"]


# --------------------------------------------------------------------------- incidents + snoozes
def _ev(ip, minutes_ago, tier, score, action="resolved"):
    return {"ip": ip, "tier": tier, "score": score, "action": action,
            "timestamp": (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()}


def test_incident_grouping_by_gap(monkeypatch, tmp_path):
    monkeypatch.setattr(incidents, "BLOCKED_IPS", str(tmp_path / "blocked.json"))
    monkeypatch.setattr(incidents, "SNOOZE_FILE", str(tmp_path / "snoozes.json"))
    entries = [_ev("1.1.1.1", 60, "Low", 0.1), _ev("1.1.1.1", 58, "Medium", 0.5),   # one incident
               _ev("1.1.1.1", 5, "High", 0.9, "pending"),                            # new incident (gap > 10 min)
               _ev("2.2.2.2", 3, "Low", 0.2)]
    incs = incidents.build_incidents(entries)
    assert len(incs) == 3
    assert incs[0]["status"] == "pending" and incs[0]["peak_tier"] == "High" and incs[0]["ip"] == "1.1.1.1"
    old = [i for i in incs if i["ip"] == "1.1.1.1" and i["status"] != "pending"][0]
    assert old["n_events"] == 2 and old["peak_tier"] == "Medium" and old["tiers"] == {"Low": 1, "Medium": 1, "High": 0}
    # snoozes
    entry = incidents.set_snooze("2.2.2.2", 2, "scheduled backup job", "admin")
    assert incidents.is_snoozed("2.2.2.2")["reason"] == "scheduled backup job"
    assert incidents.build_incidents(entries)[-1]["snoozed"]["by"] == "admin"
    assert incidents.set_snooze("3.3.3.3", 1000, "x", "a")["until"] <= (datetime.now(timezone.utc) + timedelta(hours=incidents.MAX_SNOOZE_HOURS, minutes=1)).isoformat()
    assert incidents.clear_snooze("2.2.2.2") and incidents.is_snoozed("2.2.2.2") is None
    assert entry["reason"] == "scheduled backup job"


# --------------------------------------------------------------------------- response adapters
def test_response_adapters_dry_run_and_ttl(monkeypatch, tmp_path):
    monkeypatch.setattr(ra, "ACTIONS_LOG", str(tmp_path / "actions.jsonl"))
    monkeypatch.delenv("SENTIHEALTH_DRY_RUN", raising=False)   # default: dry run
    fw = ra.FirewallAdapter()
    rec = fw.block_ip("203.0.113.9", ttl_min=1, reason="test")
    assert rec["ok"] and rec["dry_run"] and "dry-run" in rec["detail"] and rec["expires_at"]
    assert fw.block_ip("not-an-ip")["ok"] is False
    # nothing expired yet
    assert ra.expire_actions() == []
    # force the TTL into the past and check the block is reversed exactly once
    acts = ra.load_actions()
    acts[0]["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(timespec="seconds")
    with open(ra.ACTIONS_LOG, "w") as f:
        for a in acts:
            f.write(json.dumps(a) + "\n")
    undone = ra.expire_actions()
    assert len(undone) == 1 and undone[0]["action"] == "unblock_ip"
    assert ra.expire_actions() == []
    assert ra.DirectoryAdapter().lock_account("u1")["detail"].startswith("recorded only")
    st = ra.status()
    assert st["dry_run"] is True and st["actions_total"] >= 3


# --------------------------------------------------------------------------- drift
def test_drift_flags_shifted_feature():
    rng = np.random.default_rng(0)
    train = {"failed_logins": rng.poisson(1.0, 5000).astype(float), "cpu_usage": rng.uniform(0.1, 0.6, 5000)}
    stats = training_stats(train)
    same = [{"failed_logins": float(v), "cpu_usage": float(c)} for v, c in zip(rng.poisson(1.0, 500), rng.uniform(0.1, 0.6, 500))]
    rep = compute_drift(same, stats)
    assert rep["enough_data"] and rep["features"]["cpu_usage"]["status"] == "ok"
    shifted = [{"failed_logins": float(v), "cpu_usage": float(c)} for v, c in zip(rng.poisson(1.0, 500), rng.uniform(0.7, 1.0, 500))]
    rep2 = compute_drift(shifted, stats)
    assert rep2["features"]["cpu_usage"]["status"] == "drift" and rep2["overall"] == "drift"
    assert compute_drift([], stats)["overall"] == "no_data"


# --------------------------------------------------------------------------- dashboard routes
@pytest.fixture
def client(tmp_path, monkeypatch):
    """Dashboard app with isolated user store, sessions and logs."""
    monkeypatch.setenv("SENTIHEALTH_DRY_RUN", "1")
    import importlib
    import _paths
    monkeypatch.setattr(_paths, "USERS_FILE", str(tmp_path / "users.json"))
    monkeypatch.setattr(_paths, "APP_DB", str(tmp_path / "app.db"))
    monkeypatch.setattr(_paths, "LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(_paths, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(_paths, "THREAT_LOG", str(tmp_path / "logs" / "threat_log.json"))
    monkeypatch.setattr(_paths, "BLOCKED_IPS", str(tmp_path / "logs" / "blocked_ips.json"))
    monkeypatch.setattr(_paths, "LOCKED_ACCOUNTS", str(tmp_path / "logs" / "locked_accounts.json"))
    monkeypatch.setattr(_paths, "TAMPER_ALERTS", str(tmp_path / "logs" / "tamper_alerts.log"))
    monkeypatch.setattr(_paths, "AUDIT_CHAIN", str(tmp_path / "data" / "audit_chain.json"))
    monkeypatch.setattr(_paths, "AUDIT_CHAIN_REPLICA", str(tmp_path / "data" / "audit_chain_replica.json"))
    # keep analyst labels, alerts and challenges out of the real logs
    monkeypatch.setattr(_paths, "RETRAINING_DIR", str(tmp_path / "retraining"))
    monkeypatch.setattr(_paths, "RETRAINING_QUEUE", str(tmp_path / "retraining" / "retraining_queue.json"))
    monkeypatch.setattr(_paths, "ALERT_QUEUE", str(tmp_path / "logs" / "alert_queue.jsonl"))
    monkeypatch.setattr(_paths, "CHALLENGES_FILE", str(tmp_path / "logs" / "ssha_challenges.json"))
    import notifications.sentinel_notifier as _sn
    monkeypatch.setattr(_sn, "_ALERT_LOG", str(tmp_path / "logs" / "alert_queue.jsonl"))
    monkeypatch.setattr(_sn, "_CHALLENGES_FILE", str(tmp_path / "logs" / "ssha_challenges.json"))
    monkeypatch.setattr(_sn, "LOGS_DIR", str(tmp_path / "logs"))
    import sessions
    monkeypatch.setattr(sessions, "APP_DB", str(tmp_path / "app.db"))
    # Other test modules hold references to these modules, so patch their path globals in place
    # instead of re-importing them.
    import incidents as _inc, response_adapters as _ra, anchoring as _anc, self_healing_responder as _shr
    monkeypatch.setattr(_inc, "THREAT_LOG", str(tmp_path / "logs" / "threat_log.json"))
    monkeypatch.setattr(_inc, "BLOCKED_IPS", str(tmp_path / "logs" / "blocked_ips.json"))
    monkeypatch.setattr(_inc, "DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(_inc, "SNOOZE_FILE", str(tmp_path / "data" / "snoozes.json"))
    monkeypatch.setattr(_ra, "LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(_ra, "ACTIONS_LOG", str(tmp_path / "logs" / "response_actions.jsonl"))
    monkeypatch.setattr(_anc, "AUDIT_CHAIN", str(tmp_path / "data" / "audit_chain.json"))
    monkeypatch.setattr(_anc, "ANCHOR_FILE", str(tmp_path / "data" / "anchors.jsonl"))
    for name in ("AUDIT_CHAIN", "AUDIT_CHAIN_REPLICA", "BLOCKED_IPS", "LOCKED_ACCOUNTS", "LOGS_DIR", "DATA_DIR"):
        monkeypatch.setattr(_shr, name, getattr(_paths, name))
    _shr._bootstrap_chain()
    sys.modules.pop("dashboard", None)
    import dashboard
    importlib.reload(dashboard)
    dashboard.USERS_HMAC_FILE = str(tmp_path / ".users.json.hmac")
    dashboard._session_store = sessions.SessionStore(str(tmp_path / "app.db"))
    dashboard.init_db()
    dashboard.app.config["TESTING"] = True
    return dashboard.app.test_client(), dashboard


def _admin_token(client, dashboard):
    users = dashboard.load_users()
    users["admin"]["password"] = dashboard._hash_password("Str0ng-admin-pass!")
    dashboard.save_users(users)
    r = client.post("/api/auth/login", json={"username": "admin", "password": "Str0ng-admin-pass!"})
    assert r.status_code == 200, r.get_json()
    import pyotp
    code = pyotp.TOTP(dashboard.load_users()["admin"]["totp_secret"]).now()
    r = client.post("/api/auth/verify-otp", json={"username": "admin", "code": code})
    assert r.status_code == 200 and r.get_json()["token"], r.get_json()
    return r.get_json()["token"]


def test_setup_wizard_only_runs_once(client):
    # Deliberate change: the wizard now also needs the one-time setup code printed in the server console
    # (before, anyone who reached the server first could set the admin password). The old assertions are kept,
    # now sending the code.
    c, d = client
    code = d._issue_setup_token()
    assert c.get("/api/setup/status").get_json()["needs_setup"] is True
    r = c.post("/api/setup/complete", json={"password": "short", "setup_token": code})
    assert r.status_code == 400
    r = c.post("/api/setup/complete", json={"password": "A-much-longer-password-1", "setup_token": code})
    body = r.get_json()
    assert r.status_code == 200 and body["otpauth_uri"].startswith("otpauth://") and len(body["backup_codes"]) == 8
    assert "<svg" in body["qr_svg"]
    assert c.get("/api/setup/status").get_json()["needs_setup"] is False
    assert c.post("/api/setup/complete", json={"password": "Another-long-password-2", "setup_token": code}).status_code == 403
    # the new password works, the default does not
    assert c.post("/api/auth/login", json={"username": "admin", "password": "adminpass123"}).status_code == 401
    assert c.post("/api/auth/login", json={"username": "admin", "password": "A-much-longer-password-1"}).status_code == 200


def test_setup_needs_the_one_time_code_and_the_code_is_used_up(client):
    c, d = client
    code = d._issue_setup_token()
    assert d._issue_setup_token() == code                      # stable until it is used
    for body in ({"password": "A-much-longer-password-1"},
                 {"password": "A-much-longer-password-1", "setup_token": ""},
                 {"password": "A-much-longer-password-1", "setup_token": "not-the-code"}):
        d._rl_buckets.clear()
        r = c.post("/api/setup/complete", json=body)
        assert r.status_code == 403, body                      # nothing changed
    assert c.get("/api/setup/status").get_json()["needs_setup"] is True
    d._rl_buckets.clear()
    assert c.post("/api/setup/complete", json={"password": "A-much-longer-password-1", "setup_token": code}).status_code == 200
    assert not os.path.exists(d._setup_token_path())           # one use only


def test_token_not_accepted_in_query_and_stream_ticket_is_single_use(client):
    c, d = client
    token = _admin_token(c, d)
    assert c.get("/api/status").status_code == 401
    assert c.get(f"/api/status?token={token}").status_code == 401          # no tokens in URLs any more
    assert c.get("/api/status", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    t = c.post("/api/stream/ticket", headers={"Authorization": f"Bearer {token}"}).get_json()["ticket"]
    assert d._redeem_stream_ticket(t)             # valid once
    assert d._redeem_stream_ticket(t) == ""       # and never again
    c.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert c.get("/api/status", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_validation_and_rate_limit(client):
    c, d = client
    assert c.post("/api/auth/register", data="not json", content_type="text/plain").status_code == 400
    assert c.post("/api/auth/register", json={"username": "x", "password": "p"}).status_code == 400
    assert c.post("/api/auth/register", json={"username": "ok.user", "password": "long-enough-pw"}).status_code == 200
    for _ in range(4):
        c.post("/api/auth/register", json={"username": "someone.else", "password": "long-enough-pw"})
    assert c.post("/api/auth/register", json={"username": "another.one", "password": "long-enough-pw"}).status_code == 429


def test_approved_user_gets_totp_not_static_code(client):
    c, d = client
    token = _admin_token(c, d)
    c.post("/api/auth/register", json={"username": "nurse.k", "password": "a-strong-password"})
    r = c.post("/api/admin/users/nurse.k/approve", headers={"Authorization": f"Bearer {token}"})
    body = r.get_json()
    assert r.status_code == 200 and body["otpauth_uri"] and len(body["backup_codes"]) == 8 and "access_code" not in body
    r = c.post("/api/auth/login", json={"username": "nurse.k", "password": "a-strong-password"})
    assert r.get_json()["otp_channel"] == "authenticator"
    assert c.post("/api/auth/verify-otp", json={"username": "nurse.k", "code": "000000"}).status_code == 401
    import pyotp
    code = pyotp.TOTP(d.load_users()["nurse.k"]["totp_secret"]).now()
    r = c.post("/api/auth/verify-otp", json={"username": "nurse.k", "code": code})
    assert r.status_code == 200 and r.get_json()["is_admin"] is False


def test_release_block_needs_step_up_mfa_and_is_audited(client):
    c, d = client
    token = _admin_token(c, d)
    os.makedirs(os.path.dirname(d.BLOCKED_IPS), exist_ok=True)
    with open(d.BLOCKED_IPS, "w") as f:
        f.write(json.dumps({"ip": "198.51.100.7", "time": "t"}) + "\n")
    h = {"Authorization": f"Bearer {token}"}
    assert c.post("/api/blocked/198.51.100.7/release", json={"totp_code": "000000"}, headers=h).status_code == 401
    import pyotp
    code = pyotp.TOTP(d.load_users()["admin"]["totp_secret"]).now()
    r = c.post("/api/blocked/198.51.100.7/release", json={"totp_code": code, "reason": "false positive"}, headers=h)
    assert r.status_code == 200 and r.get_json()["removed_from_blocklist"] is True
    assert open(d.BLOCKED_IPS).read().strip() == ""
    chain = json.load(open(d.AUDIT_CHAIN))
    assert chain[-1]["action"] == "release_block" and chain[-1]["details"]["ip"] == "198.51.100.7"
    # snooze route + audit
    r = c.post("/api/entities/10.0.0.5/snooze", json={"hours": 2, "reason": "backup job"}, headers=h)
    assert r.status_code == 200
    assert c.get("/api/incidents", headers=h).get_json()["snoozes"]["10.0.0.5"]["reason"] == "backup job"
    assert c.delete("/api/entities/10.0.0.5/snooze", headers=h).get_json()["removed"] is True
    assert c.get("/healthz").get_json()["status"] == "ok"
    assert c.get("/api/healthz").get_json()["status"] == "ok"   # the path the dashboard's health badge calls


def test_research_summary_needs_auth_and_matches_report(client):
    c, d = client
    assert c.get("/api/research").status_code == 401
    r = c.get("/api/research", headers={"Authorization": f"Bearer {_admin_token(c, d)}"})
    if r.status_code == 404:
        pytest.skip("evaluation/cert_sessions.json not generated")
    xgb = {row["alpha"]: row for row in r.get_json()["detectors"]["xgb"]["rows"]}[0.01]
    # evaluation/CERT_SESSIONS.md, time-ordered, xgb, alpha 0.01: 1.01 %, 0 / 145 roles above alpha, 66.32 % caught
    assert round(100 * xgb["per_role"]["legit_deceived"], 2) == 1.01
    assert xgb["per_role"]["roles_above_alpha"] == [0, 145]
    assert round(100 * xgb["per_role"]["malicious_deceived"], 2) == 66.32


def test_concurrent_chain_appends_keep_replica_in_sync(monkeypatch, tmp_path):
    import threading
    import self_healing_responder as shr
    monkeypatch.setattr(shr, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(shr, "AUDIT_CHAIN", str(tmp_path / "chain.json"))
    monkeypatch.setattr(shr, "AUDIT_CHAIN_REPLICA", str(tmp_path / "replica.json"))
    shr._bootstrap_chain()
    threads = [threading.Thread(target=shr.append_admin_block, args=("incident_report", {"n": i}, "admin")) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    primary, replica = (json.load(open(tmp_path / n)) for n in ("chain.json", "replica.json"))
    assert len(primary) == len(replica) == 21          # genesis + 20, none lost
    assert [b["entry_hash"] for b in primary] == [b["entry_hash"] for b in replica]
    assert shr.verify_chain_integrity()


def test_admin_login_needs_the_authenticator_and_leaks_no_code(client, capsys):
    # Deliberate change (2026-12-02): this test failed once in a full run and never again in ~100 reruns; the cause
    # was not found (the likeliest one is unrelated output from a background thread of an earlier test, which the old
    # check `"OTP" not in out` would have caught). The intent is kept and made precise: no valid code may appear in
    # the response or the console, and the wrong-code probe may not be a code of the neighbouring time steps.
    import pyotp
    c, d = client
    _admin_token(c, d)                                            # completes setup and enrols TOTP
    capsys.readouterr()
    secret = d.load_users()["admin"]["totp_secret"]
    totp = pyotp.TOTP(secret)
    now = time.time()
    valid = {totp.at(now + k * 30) for k in (-1, 0, 1)}
    r = c.post("/api/auth/login", json={"username": "admin", "password": "Str0ng-admin-pass!"})
    body = r.get_json()
    assert r.status_code == 200 and body["otp_channel"] == "authenticator"
    out = capsys.readouterr().out
    assert not any(code in out or code in json.dumps(body) for code in valid)
    wrong = next(x for x in ("000000", "111111", "222222") if x not in valid)
    assert c.post("/api/auth/verify-otp", json={"username": "admin", "code": wrong}).status_code == 401
    assert c.post("/api/auth/verify-otp", json={"username": "admin", "code": totp.now()}).status_code == 200


def _threat(d, ip, action="auto-locked"):
    os.makedirs(os.path.dirname(d.THREAT_LOG), exist_ok=True)
    with open(d.THREAT_LOG, "a") as f:
        f.write(json.dumps({"ip": ip, "tier": "High", "score": 0.95, "timestamp": "2026-12-01T10:00:00+00:00", "action": action}) + "\n")


def test_incident_takes_one_label_and_shows_it(client):
    c, d = client
    h = {"Authorization": f"Bearer {_admin_token(c, d)}"}
    _threat(d, "203.0.113.9")
    iid = c.get("/api/incidents", headers=h).get_json()["incidents"][0]["id"]
    assert c.post("/api/review", json={"incident_id": iid, "label": "benign"}, headers=h).status_code == 200
    assert c.post("/api/review", json={"incident_id": iid, "label": "attack"}, headers=h).status_code == 409
    assert c.get("/api/incidents", headers=h).get_json()["incidents"][0]["label"] == "benign"


def test_stasis_release_needs_mfa_and_uses_the_challenge_ip(client):
    import pyotp
    import notifications.sentinel_notifier as sn
    c, d = client
    h = {"Authorization": f"Bearer {_admin_token(c, d)}"}
    _threat(d, "198.51.100.20")
    with open(d.BLOCKED_IPS, "w") as f:
        f.write(json.dumps({"ip": "198.51.100.20", "time": "t"}) + "\n")
    with open(sn._CHALLENGES_FILE, "w") as f:
        json.dump({"abc123": {"status": "expired", "timestamp": "2026-12-01T10:00:00+00:00", "metadata": {"ip": "198.51.100.20"}}}, f)
    assert c.get("/api/alerts/stasis", headers=h).get_json()["stasis"][0]["ip"] == "198.51.100.20"
    assert c.post("/api/alerts/abc123/retroactive", json={"action": "release", "totp_code": "000000"}, headers=h).status_code == 401
    code = pyotp.TOTP(d.load_users()["admin"]["totp_secret"]).now()
    r = c.post("/api/alerts/abc123/retroactive", json={"action": "release", "totp_code": code}, headers=h)
    assert r.status_code == 200 and r.get_json()["removed_from_blocklist"] is True
    assert json.load(open(d.AUDIT_CHAIN))[-1]["action"] == "release_block"


def test_ledger_card_reports_a_replica_mismatch(client):
    c, d = client
    h = {"Authorization": f"Bearer {_admin_token(c, d)}"}
    assert c.get("/api/status", headers=h).get_json()["blockchain_status"] == "INTACT"
    import self_healing_responder as shr
    chain = json.load(open(shr.AUDIT_CHAIN_REPLICA))
    json.dump(chain + [dict(chain[-1], block_index=len(chain))], open(shr.AUDIT_CHAIN_REPLICA, "w"))
    body = c.get("/api/status", headers=h).get_json()
    assert body["blockchain_status"] == "COMPROMISED" and "Replica" in body["blockchain_detail"]


def test_a_simulation_cannot_start_twice_while_running(client, monkeypatch):
    import subprocess
    c, d = client
    h = {"Authorization": f"Bearer {_admin_token(c, d)}"}

    class Running:
        def poll(self):
            return None                                   # still running

    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: Running())
    import routes_simulation   # the simulation state moved here from dashboard.py (same behaviour, different module)
    monkeypatch.setattr(routes_simulation, "_running_sims", {})
    assert c.post("/api/admin/simulate/brute_force", json={}, headers=h).status_code == 200
    assert c.post("/api/admin/simulate/brute_force", json={}, headers=h).status_code == 409


# --------------------------------------------------------------------------- review fixes: open routes, plaintext, sign-ups, demo, safety panel
def test_legacy_telegram_routes_are_gone(client):
    c, _ = client
    assert c.post("/api/telegram/start-threat-await", json={"timeout": 1}).status_code == 404
    assert c.get("/api/telegram/threat-status").status_code == 404
    assert c.post("/api/telegram/resolve", json={"decision": "YES"}).status_code == 404


def test_plaintext_password_never_logs_in_and_is_hashed_at_start(client):
    c, d = client
    users = d.load_users()
    users["old.user"] = {"password": "plain-old-password", "role": "user", "status": "approved"}
    d.save_users(users)
    assert d._check_password("plain-old-password", "plain-old-password") is False   # a raw value is never a match
    d.init_db()   # start-up migration
    stored = d.load_users()["old.user"]["password"]
    assert stored.startswith("pbkdf2:") and "plain-old-password" not in stored
    assert d._check_password("plain-old-password", stored) is True


def test_pending_registrations_are_capped(client, monkeypatch):
    c, d = client
    monkeypatch.setattr(d, "_MAX_PENDING_REGISTRATIONS", 2)
    for i in range(2):
        d._rl_buckets.clear()
        r = c.post("/api/auth/register", json={"username": f"new.user{i}", "password": "a-long-enough-password"})
        assert r.status_code == 200, r.get_json()
    d._rl_buckets.clear()
    r = c.post("/api/auth/register", json={"username": "new.user9", "password": "a-long-enough-password"})
    assert r.status_code == 429


def test_demo_routes_need_an_admin_and_report_progress(client, monkeypatch):
    c, d = client
    assert c.post("/api/admin/simulate/demo").status_code == 401
    assert c.get("/api/admin/simulate/status").status_code == 401
    h = {"Authorization": f"Bearer {_admin_token(c, d)}"}
    import routes_simulation
    monkeypatch.setattr(routes_simulation, "_DEMO_ORDER", [])   # no real attack scripts in a test
    d._rl_buckets.clear()
    r = c.post("/api/admin/simulate/demo", headers=h)
    assert r.status_code == 200 and r.get_json()["success"] is True
    import time
    for _ in range(50):
        st = c.get("/api/admin/simulate/status", headers=h).get_json()
        if not st["demo"]["running"]:
            break
        time.sleep(0.05)
    assert st["demo"]["running"] is False and st["demo"]["finished_at"]


def test_deception_safety_panel_data(client):
    c, d = client
    assert c.get("/api/deception/safety").status_code == 401
    r = c.get("/api/deception/safety", headers={"Authorization": f"Bearer {_admin_token(c, d)}"})
    assert r.status_code == 200
    body = r.get_json()
    assert body["fail_safe"] == (body["gate"] is None or not body["gate"]["active"])   # no usable gate means no deception
    assert "clinical" in body["never_deceived"]["safe_vlans"]
    assert set(body["live"]) == {"flagged", "none", "noise_only", "full"}
    if body["benchmark"]:
        assert body["benchmark"]["alpha"] == 0.01 and body["benchmark"]["legit_deceived"] < 0.02


def test_rate_limits_survive_a_restart_and_are_shared(tmp_path):
    from rate_limit_store import RateLimitStore
    db = str(tmp_path / "rl.db")
    a = RateLimitStore(db)
    assert [a.allow("login|1.2.3.4", 3, now=1000.0) for _ in range(4)] == [True, True, True, False]
    b = RateLimitStore(db)                        # a second worker, or the same one after a restart
    assert b.allow("login|1.2.3.4", 3, now=1010.0) is False
    assert b.allow("login|5.6.7.8", 3, now=1010.0) is True       # another client is not affected
    assert b.allow("login|1.2.3.4", 3, now=1061.0) is True       # the minute has passed
    a.clear()
    assert b.allow("login|1.2.3.4", 1, now=1062.0) is True


def test_bootstrap_runs_once_and_the_wsgi_entry_calls_it(client, monkeypatch):
    # Under gunicorn `dashboard:app` skipped init_db() (no setup code, no watchers). api/wsgi.py now calls bootstrap().
    c, d = client
    calls = []
    monkeypatch.setattr(d, "init_db", lambda: calls.append("init"))
    monkeypatch.setattr(d._routes_events, "start_challenge_watcher", lambda push: calls.append("challenges"))
    monkeypatch.setattr(d._routes_events, "start_threat_log_watcher", lambda push, path: calls.append("threats"))
    monkeypatch.setattr(d, "_bootstrapped", False)
    d.bootstrap()
    d.bootstrap()
    assert calls == ["init", "challenges", "threats"]
    src = open(os.path.join(_PROJECT_ROOT, "api", "wsgi.py")).read()
    assert "dashboard.bootstrap()" in src and "wsgi:app" in open(os.path.join(_PROJECT_ROOT, "docker-compose.yml")).read()


def test_user_store_does_not_reimport_a_users_json_after_the_table_was_emptied(tmp_path):
    import sqlite3
    sys.path.insert(0, os.path.join(_PROJECT_ROOT, "security"))
    from user_store import UserStore
    alerts = []
    db = str(tmp_path / "users.db")
    store = UserStore(db, b"k" * 32, on_tamper=alerts.append)
    store.save({"admin": {"role": "admin", "password": "x"}})
    assert set(store.load()) == {"admin"} and not alerts
    with sqlite3.connect(db) as c:                                   # an attacker with file access wipes the table ...
        c.execute("DELETE FROM users")
    (tmp_path / "users.json").write_text(json.dumps({"evil": {"role": "admin", "password": "y"}}))   # ... and drops a crafted file
    assert store.import_json(str(tmp_path / "users.json")) == 0
    assert store.load() == {} and any("emptied" in a or "not imported" in a for a in alerts)
    fresh = UserStore(str(tmp_path / "fresh.db"), b"k" * 32)          # a genuine fresh install still migrates
    assert fresh.import_json(str(tmp_path / "users.json")) == 1


def test_evidence_endpoints_need_login_and_serve_only_indexed_reports(client):
    c, d = client
    assert c.get("/api/evidence/summary").status_code == 401
    h = {"Authorization": f"Bearer {_admin_token(c, d)}"}
    body = c.get("/api/evidence/summary", headers=h).get_json()
    assert [t["tier"] for t in body["tiers"]] == ["Low", "Medium", "High"]
    assert len(body["openemr"]["versions"]) == 5 and body["studies"]
    ok = c.get("/api/evidence/report/BASELINES.md", headers=h)
    assert ok.status_code == 200 and "Baselines" in ok.get_json()["text"]
    for bad in ("../README.md", "README.md", "OPENEMR_before_retrain.md.bak", "evidence_index.json"):
        assert c.get(f"/api/evidence/report/{bad}", headers=h).status_code == 404

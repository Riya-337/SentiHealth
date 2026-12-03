#!/usr/bin/env python3
"""
openemr_adapter.py — feed OpenEMR's own audit log to the SentiHealth sentinel.

OpenEMR (deploy/openemr) records every login, chart view and page request in its `log` table. This
adapter polls new rows, turns each relevant one into the same signed raw record the Node webapp
writes to logs/events.jsonl, and the live sentinel scores it with no change. Staff roles come from
OpenEMR's access groups (Physicians, Clinicians, Front Office, ...), so the per-role deception gate
calibrates on the hospital's real role structure.

Mapping (OpenEMR 7.0.x):
  login (success / failure)            -> logins, login_failures; the client IP is in the comment
  view with a patient_id               -> one chart opened (ehr_reads)
  http-request-*                       -> one request; the URL path counts towards distinct endpoints
  *-select / *-update / other-*        -> skipped (one row per SQL query, far below request level)
Rows after a login carry no IP, so a user's rows take the IP of that user's last login.
OpenEMR does not log response sizes; exported volume comes from the FHIR proxy (deception/fhir_proxy.py).

    python3 core/openemr_adapter.py            # needs deploy/openemr/.env and the containers running
"""
from __future__ import annotations

import base64
import json
import ipaddress
import os
import re
import subprocess
import sys
import time
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (_ROOT, os.path.join(_ROOT, "security")):
    if p not in sys.path:
        sys.path.insert(0, p)
from _paths import EVENTS_LOG, LOGS_DIR  # noqa: E402
from event_signing import sign_event  # noqa: E402

STATE_FILE = os.path.join(LOGS_DIR, "openemr_adapter_state.json")
POLL_SEC = 2.0
CONTAINER = os.environ.get("OPENEMR_CONTAINER", "openemr-openemr-1")
# OpenEMR logs a client behind a proxy as "172.18.0.1 (10.20.30.40)". The address in brackets comes from the
# X-Forwarded-For header, which a client can forge unless a trusted proxy sets it, so it is used only when
# OPENEMR_TRUST_FORWARDED=1 (a deployment where OpenEMR sits behind your own proxy). Otherwise the first address
# counts: a forged header cannot make an attacker look like a new, clean entity.
TRUST_FORWARDED = os.environ.get("OPENEMR_TRUST_FORWARDED", "0") == "1"
_FORWARDED = re.compile(r"\(([0-9a-fA-F:.]+)\)")


def _valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def container_cpu(name: str = CONTAINER, _cache: dict = {}) -> float:
    """CPU load of the EHR's web container as a fraction of the host (0 to 1), cached for 5 s.
    OpenEMR's audit log has no CPU figure, but the models use one (a real signal for bulk exports and floods);
    a constant 0 would look abnormal to them. Without Docker the neutral fallback is 0.3, about the normal
    level in the training data, which makes the feature uninformative instead of misleading."""
    now = time.time()
    if now - _cache.get("t", 0) < _cache.get("ttl", 5):
        return _cache["v"]
    try:
        out = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}", name], capture_output=True, text=True, timeout=5)
        pct = float(out.stdout.strip().rstrip("%"))
        if "ncpu" not in _cache:
            n = subprocess.run(["docker", "info", "--format", "{{.NCPU}}"], capture_output=True, text=True, timeout=5).stdout.strip()
            _cache["ncpu"] = max(1, int(n or 1))
        value = max(0.0, min(1.0, pct / 100.0 / _cache["ncpu"]))
        ttl = 5
    except (OSError, ValueError, subprocess.SubprocessError):
        value, ttl = 0.3, 60          # Docker missing or slow: use the neutral value and do not retry (and block) every poll
    _cache.update(t=now, v=value, ttl=ttl)
    return value


def _comment(row: dict) -> str:
    try:
        return base64.b64decode(row.get("comments") or "").decode("utf-8", "replace")
    except ValueError:
        return ""


def map_row(row: dict, last_ip: dict, roles: dict, endpoints: dict, cpu: float = 0.0) -> dict | None:
    """One OpenEMR `log` row -> a signed-event dict for logs/events.jsonl, or None to skip it.
    `last_ip`, `endpoints`: per-user state kept by the caller (updated in place). `cpu`: the EHR host's load at that moment."""
    event, user = row.get("event") or "", row.get("user") or ""
    if not user:
        return None
    rec = {"logins": 0, "login_failures": 0, "ehr_reads": 0, "requests": 0}
    if event == "login":
        text = _comment(row)                       # "success: 172.18.0.1" / "failure: 172.18.0.1. user password incorrect"
        ip = text.split(":", 1)[1].strip().split(" ")[0].rstrip(".") if ":" in text else ""
        fwd = _FORWARDED.search(text)
        if TRUST_FORWARDED and fwd and _valid_ip(fwd.group(1)):
            ip = fwd.group(1)
        if ip:
            last_ip[user] = ip
        rec["logins"] = 1
        rec["login_failures"] = 0 if row.get("success") else 1
    elif event == "view" and (row.get("patient_id") or 0) > 0:
        rec["ehr_reads"] = 1
    elif event.startswith("http-request"):
        rec["requests"] = 1
        endpoints.setdefault(user, set()).add(_comment(row).split("?", 1)[0])
    else:
        return None
    ip = last_ip.get(user, "0.0.0.0")
    ts = row["date"].isoformat() + "+00:00" if hasattr(row["date"], "isoformat") else str(row["date"])
    role = roles.get(user, "unknown")
    raw = {"ts": ts, "user_id": user, "role": role, "ip": ip, "export_kb": 0.0, "internal_hosts": 1,
           "distinct_endpoints": len(endpoints.get(user, ())), "cpu_usage": round(float(cpu), 3), "mem_spike": 0, **rec}
    return {"event_id": f"openemr-{row['id']}", "timestamp": ts, "endpoint": "openemr:" + event, "user_id": user,
            "ip_address": ip, "source_ip": ip, "session_id": f"{user}@{ip}",
            "features": {"attack_type": "normal", "asset_type": "ehr", "user_id": user, "role": role}, "raw": raw}


def _connect():
    import pymysql
    env = {}
    with open(os.path.join(_ROOT, "deploy", "openemr", ".env")) as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                env[k] = v
    return pymysql.connect(host=os.environ.get("OPENEMR_DB_HOST", "127.0.0.1"), port=int(os.environ.get("OPENEMR_DB_PORT", "3307")),
                           user="openemr", password=env["OE_DB_PASS"], database="openemr",
                           cursorclass=pymysql.cursors.DictCursor, autocommit=True)


def _roles(cur) -> dict:
    """username -> OpenEMR access group (the most specific one when a user is in several)."""
    cur.execute("SELECT a.value AS user, g.name AS grp FROM gacl_aro a JOIN gacl_groups_aro_map m ON m.aro_id = a.id "
                "JOIN gacl_aro_groups g ON g.id = m.group_id")
    out: dict = {}
    for r in cur.fetchall():
        if r["grp"] != "OpenEMR Users":
            out[r["user"]] = r["grp"]
    return out


def main() -> None:
    state = json.load(open(STATE_FILE)) if os.path.exists(STATE_FILE) else {"last_id": 0, "last_ip": {}}
    conn = _connect()
    endpoints: dict = {}
    print(f"[openemr-adapter] following OpenEMR log from id {state['last_id']} -> {EVENTS_LOG}", flush=True)
    while True:
        with conn.cursor() as cur:
            roles = _roles(cur)
            cur.execute("SELECT id, date, event, user, patient_id, success, comments FROM log WHERE id > %s ORDER BY id LIMIT 1000",
                        (state["last_id"],))
            rows = cur.fetchall()
        if rows:
            cpu = container_cpu()
            lines = [sign_event(e) for e in (map_row(r, state["last_ip"], roles, endpoints, cpu) for r in rows) if e]
            if lines:
                with open(EVENTS_LOG, "a") as f:
                    f.write("".join(line + "\n" for line in lines))
            state["last_id"] = rows[-1]["id"]
            tmp = STATE_FILE + f".{uuid.uuid4().hex}"
            with open(tmp, "w") as f:
                json.dump(state, f)
            os.replace(tmp, STATE_FILE)           # resume point survives restarts
            print(f"[openemr-adapter] {len(rows)} rows -> {len(lines)} events (last id {state['last_id']})", flush=True)
        time.sleep(POLL_SEC)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
fhir_proxy.py — Mirage in front of OpenEMR's FHIR R4 API.

Clients talk to this proxy instead of OpenEMR. Every request is forwarded unchanged, except one case:
the caller's IP is on Mirage's flagged list (logs/mirage_sessions.json, written by the live sentinel
after the conformal gate) with mode "full", the request carries a bearer token, and it reads Patient
resources. That caller gets synthetic FHIR Patients with canary identifiers instead of real records.
OpenEMR's code is untouched.

Unauthenticated callers are always forwarded (OpenEMR answers 401): decoys for a caller with no token
would reveal the deception. The proxy is also the sensor for API traffic, because behind it OpenEMR
only sees the proxy's address: each request becomes a signed raw record in logs/events.jsonl with the
real client IP, the number of Patient resources returned and the response size.

    OPENEMR_URL=https://127.0.0.1:9300 python3 deception/fhir_proxy.py     # listens on 127.0.0.1:9400
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone

import requests
from flask import Flask, Response, request

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (_ROOT, os.path.join(_ROOT, "security"), os.path.join(_ROOT, "deception")):
    if p not in sys.path:
        sys.path.insert(0, p)
from _paths import EVENTS_LOG, MIRAGE_SESSIONS  # noqa: E402
from event_signing import sign_event  # noqa: E402
from honey_data import generate_patient_record  # noqa: E402

UPSTREAM = os.environ.get("OPENEMR_URL", "https://127.0.0.1:9300").rstrip("/")
# Local OpenEMR uses a self-signed certificate; point OPENEMR_CA at its certificate in any real setup.
_ca = os.environ.get("OPENEMR_CA", "")
VERIFY = _ca if _ca else os.environ.get("OPENEMR_INSECURE_TLS", "0") != "1"
PATIENT_READ = re.compile(r"^/apis/[^/]+/fhir/Patient(/[^/?]+)?$")
HOP = {"connection", "keep-alive", "transfer-encoding", "content-encoding", "content-length", "host", "upgrade"}

app = Flask(__name__)


def mirage_mode(ip: str) -> str:
    try:
        with open(MIRAGE_SESSIONS) as f:
            return json.load(f).get(ip, {}).get("mode", "none")
    except (OSError, ValueError):
        return "none"


def decoy_patient(session_id: str) -> dict:
    """A synthetic FHIR R4 Patient; the canary sits in the MRN so a leak is traceable to this session."""
    r = generate_patient_record(session_id=session_id)
    given, family = r["name"].split(" ", 1)
    return {"resourceType": "Patient", "id": str(uuid.uuid4()),
            "identifier": [{"type": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/v2-0203", "code": "MR"}]},
                            "value": r["_canary"]}],
            "name": [{"use": "official", "family": family, "given": [given]}],
            "gender": "unknown", "birthDate": r["dob"]}


def decoy_response(path: str, session_id: str) -> tuple[dict, int]:
    if PATIENT_READ.match(path).group(1):                       # Patient/<id>
        return decoy_patient(session_id), 1
    entries = [{"resource": decoy_patient(session_id)} for _ in range(10)]
    return {"resourceType": "Bundle", "type": "searchset", "total": len(entries), "entry": entries}, len(entries)


def record(ip: str, token: str, path: str, status: int, n_patients: int, size: int, mode: str) -> None:
    ts = datetime.now(timezone.utc).isoformat()
    user = "fhir:" + hashlib.sha256(token.encode()).hexdigest()[:10] if token else "anonymous"
    raw = {"ts": ts, "user_id": user, "role": "fhir_client", "ip": ip, "logins": 0, "login_failures": int(status == 401),
           "ehr_reads": n_patients, "export_kb": round(size / 1024, 2), "requests": 1, "distinct_endpoints": 1,
           "internal_hosts": 1, "cpu_usage": 0.0, "mem_spike": 0}
    event = {"event_id": str(uuid.uuid4()), "timestamp": ts, "endpoint": path, "user_id": user, "ip_address": ip, "source_ip": ip,
             "status_code": status, "session_id": f"{user}@{ip}", "mirage_mode": mode,
             "features": {"attack_type": "normal", "asset_type": "ehr", "user_id": user}, "raw": raw}
    with open(EVENTS_LOG, "a") as f:
        f.write(sign_event(event) + "\n")


@app.route("/<path:sub>", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def proxy(sub: str):
    path, ip = "/" + sub, request.remote_addr or "0.0.0.0"   # direct connections only: X-Forwarded-For is not trusted
    auth = request.headers.get("Authorization", "")
    token = auth[7:] if auth.lower().startswith("bearer ") else ""
    mode = mirage_mode(ip)
    if mode == "full" and token and request.method == "GET" and PATIENT_READ.match(path):
        body, n = decoy_response(path, f"{ip}")
        data = json.dumps(body).encode()
        record(ip, token, path, 200, n, len(data), mode)
        return Response(data, 200, content_type="application/fhir+json")
    up = requests.request(request.method, UPSTREAM + path, params=request.args, data=request.get_data(),
                          headers={k: v for k, v in request.headers if k.lower() not in HOP},
                          verify=VERIFY, timeout=30, allow_redirects=False)
    n = 0
    if up.headers.get("content-type", "").split(";")[0] in ("application/fhir+json", "application/json"):
        try:
            b = up.json()
            n = len(b.get("entry", [])) if b.get("resourceType") == "Bundle" else int(b.get("resourceType") == "Patient")
        except ValueError:
            pass
    record(ip, token, path, up.status_code, n, len(up.content), mode)
    return Response(up.content, up.status_code, [(k, v) for k, v in up.headers.items() if k.lower() not in HOP])


if __name__ == "__main__":
    if VERIFY is False:
        print("[fhir-proxy] WARNING: TLS verification to OpenEMR is off (OPENEMR_INSECURE_TLS=1); local testing only")
    app.run(host="127.0.0.1", port=int(os.environ.get("FHIR_PROXY_PORT", "9400")))

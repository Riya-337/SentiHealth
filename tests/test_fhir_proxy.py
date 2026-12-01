import json

import fhir_proxy as fp


class _Up:
    status_code, content = 200, json.dumps({"resourceType": "Bundle", "entry": [{"resource": {"resourceType": "Patient"}}]}).encode()
    headers = {"content-type": "application/fhir+json"}

    def json(self):
        return json.loads(self.content)


def test_flagged_authenticated_patient_read_gets_decoys_everything_else_is_forwarded(monkeypatch, tmp_path):
    flagged = tmp_path / "mirage.json"
    events = tmp_path / "events.jsonl"
    monkeypatch.setattr(fp, "MIRAGE_SESSIONS", str(flagged))
    monkeypatch.setattr(fp, "EVENTS_LOG", str(events))
    monkeypatch.setattr(fp, "generate_patient_record", lambda session_id="": {
        "name": "Ada Decoy", "dob": "1970-01-01", "_canary": "canary_x"})
    calls = []
    monkeypatch.setattr(fp.requests, "request", lambda *a, **k: calls.append(a) or _Up())
    c = fp.app.test_client()
    bearer = {"Authorization": "Bearer t0ken"}

    flagged.write_text(json.dumps({"127.0.0.1": {"mode": "full"}}))
    r = c.get("/apis/default/fhir/Patient", headers=bearer)
    body = r.get_json()
    assert body["resourceType"] == "Bundle" and body["entry"][0]["resource"]["identifier"][0]["value"] == "canary_x"
    assert not calls                                             # the real EHR was never queried
    c.get("/apis/default/fhir/Patient")                          # no token: forwarded, never decoyed
    c.get("/apis/default/fhir/Observation", headers=bearer)      # not a Patient read: forwarded
    flagged.write_text(json.dumps({"127.0.0.1": {"mode": "noise_only"}}))
    c.get("/apis/default/fhir/Patient", headers=bearer)          # not 'full': forwarded
    assert len(calls) == 3
    lines = events.read_text().splitlines()
    assert len(lines) == 4 and all("\tsig=" in l for l in lines)
    assert json.loads(lines[0].split("\t")[0])["raw"]["ehr_reads"] == 10

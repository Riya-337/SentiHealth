"""
routes_evidence.py: what the models do and what was measured, for the dashboard's "Model & evidence" panel.

  GET /api/evidence/summary          tier meanings, the unsupervised-flag and range-guard settings in force, gate
                                     calibration progress, the OpenEMR result across versions, the list of studies
  GET /api/evidence/report/<name>    the text of one evaluation report (only evaluation/*.md files named in the index)

Everything is read from files (models/decision_policy.json, models/deception_gate.json, evaluation/evidence_index.json);
nothing is computed or estimated here, and a missing source says so.
"""
from __future__ import annotations

import json
import math
import os
import re

from flask import jsonify

from _paths import p as _p

TIERS = [
    {"tier": "Low", "meaning": "Normal for this user and address.", "action": "Log only."},
    {"tier": "Medium", "meaning": "Unusual, or a rule fired (4-15 failed logins, or sustained unsupervised flags).",
     "action": "Restrict and alert an analyst."},
    {"tier": "High", "meaning": "The model, a rule, the range guard, or sustained flags with support say attack.",
     "action": "Throttle and wait for a human; the deception gate may serve decoys once calibrated."},
]
_NAME = re.compile(r"^[A-Za-z0-9_]+\.md$")
_MAX_REPORT_BYTES = 600_000


def _read_json(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _allowed_reports() -> set[str]:
    idx = _read_json(_p("evaluation", "evidence_index.json")) or {}
    names = {v.get("file") for v in idx.get("openemr_versions", [])} | {s.get("file") for s in idx.get("studies", [])}
    return {n for n in names if isinstance(n, str) and _NAME.match(n)}


def register(app, *, require_auth) -> None:
    @app.route("/api/evidence/summary")
    @require_auth()
    def api_evidence_summary():
        policy = _read_json(_p("models", "decision_policy.json")) or {}
        gate = _read_json(_p("models", "deception_gate.json"))
        idx = _read_json(_p("evaluation", "evidence_index.json")) or {}
        uns = policy.get("unsupervised")
        guard = policy.get("range_guard")
        gate_info = None
        if gate is not None:
            alpha = float(gate.get("alpha_noise") or 0.01)
            needed = max(0, math.ceil(1 / alpha) - 1)
            gate_info = {"alpha_noise": alpha, "n_cal": int(gate.get("n_cal") or 0), "sessions_needed": needed,
                         "active": gate.get("tau_noise") is not None, "margin_note": "The default 0.7 margin raises the need to about 142 sessions."}
        return jsonify({
            "tiers": TIERS,
            "supervised_model": policy.get("supervised_model"),
            "sustained_flags": None if not uns else {"window_min": uns.get("window_min"), "medium_flags": uns.get("medium_flags"),
                                                     "high_flags": uns.get("high_flags"), "threshold": uns.get("threshold")},
            "range_guard": None if not guard else {"factor": guard.get("factor"), "limits": guard.get("normal_p999", {})},
            "gate": gate_info,
            "openemr": {"versions": idx.get("openemr_versions", []), "caveat": idx.get("openemr_caveat", "")},
            "studies": idx.get("studies", []),
            "data_note": "All studies use simulated data unless a report says otherwise.",
        })

    @app.route("/api/evidence/report/<name>")
    @require_auth()
    def api_evidence_report(name: str):
        if not _NAME.match(name) or name not in _allowed_reports():
            return jsonify({"error": "Unknown report."}), 404
        path = _p("evaluation", name)
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read(_MAX_REPORT_BYTES + 1)
        except OSError:
            return jsonify({"error": "Report file not found on this installation."}), 404
        return jsonify({"name": name, "text": text[:_MAX_REPORT_BYTES], "truncated": len(text) > _MAX_REPORT_BYTES})

"""
routes_research.py: the dashboard's evidence routes, split out of dashboard.py.

  /api/research          CERT r4.2 results of the per-role conformal deception gate (research panel)
  /api/deception/status  Mirage policy thresholds and the canary count (admin)
  /api/deception/safety  the headline claim with the numbers behind it (alpha, gate state, live counts)

`register()` receives the dashboard's own auth decorators, so these routes obey the same sessions and
the same rate limits, and tests that replace the dashboard's session store still apply.
"""
from __future__ import annotations

import json
import math
import os

from flask import jsonify

from _paths import CANARY_LOG, p as _p


def _get_deception_policy() -> dict:
    path = _p("config", "deception_policy.json")
    if not os.path.exists(path):
        return {}
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return {}


def _research_summary(path: str) -> dict:
    """Headline numbers of the CERT r4.2 session experiment (ml/datasets/cert_sessions.py), aggregated
    over seeds the same way its write_report does: pooled rates, worst role = max of per-role seed means,
    roles above alpha = significant role-seeds with users as clusters."""
    with open(path) as f:
        d = json.load(f)
    runs = d["runs"]
    out = {"info": d["info"], "generated_at": d["generated_at"], "seeds": len(runs), "detectors": {}}
    for det in runs[0]["detectors"]:
        rows, roles = [], {}
        for a in sorted(runs[0]["detectors"][det]["temporal"]["per_role"], key=float, reverse=True):
            blk = {rule: [r["detectors"][det]["temporal"][rule][a] for r in runs] for rule in ("per_role", "shared")}

            def per_group(bs):
                acc: dict = {}
                for b in bs:
                    for g, v in b["excess"]["per_group"].items():
                        acc.setdefault(g, []).append(v["rate"])
                return {g: sum(v) / len(v) for g, v in acc.items()}

            def above(bs):
                eu = [b.get("excess_users") for b in bs]
                return None if None in eu else [sum(e["n_significant"] for e in eu), sum(e["n_groups"] for e in eu)]

            row = {"alpha": float(a)}
            for rule, bs in blk.items():
                pg = per_group(bs)
                row[rule] = {
                    "legit_deceived": sum(b["legit_deceived_count"] for b in bs) / sum(b["legit_sessions"] for b in bs),
                    "worst_role": max(pg.values(), default=0.0),
                    "roles_above_alpha": above(bs),
                    "malicious_deceived": sum(b["attack_deceived"] for b in bs) / len(bs),
                }
                if a == "0.01":
                    for g, v in pg.items():
                        roles.setdefault(g, {})[rule] = v
            rows.append(row)
        out["detectors"][det] = {
            "session_roc_auc": sum(r["detectors"][det]["session_roc_auc"] for r in runs) / len(runs),
            "session_pr_auc": sum(r["detectors"][det]["session_pr_auc"] for r in runs) / len(runs),
            "rows": rows,
            "roles_at_0_01": [{"role": g, **v} for g, v in sorted(roles.items())],
        }
    return out


_research_cache: dict = {}


def register(app, *, require_auth, rate_limit=None) -> None:
    """Add the routes to `app`; `require_auth` is the dashboard's decorator factory."""
    @app.route("/api/research")
    @require_auth()
    def api_research():
        """CERT r4.2 results of the per-role conformal deception gate, for the dashboard's research panel."""
        path = _p("evaluation", "cert_sessions.json")
        if not os.path.exists(path):
            return jsonify({"error": "run ml/datasets/cert_sessions.py first"}), 404
        mtime = os.path.getmtime(path)
        if _research_cache.get("mtime") != mtime:  # the file is ~5 MB: summarise once per version
            _research_cache.update(mtime=mtime, data=_research_summary(path))
        return jsonify(_research_cache["data"])



    # ---------------------------------------------------------------------------
    # Mirage deception status (admin only)
    # ---------------------------------------------------------------------------

    @app.route("/api/deception/status", methods=["GET"])
    @require_auth(admin_only=True)
    def api_deception_status():
        """Return active Mirage deception sessions and canary registry summary."""
        canary_count = 0
        if os.path.exists(CANARY_LOG):
            with open(CANARY_LOG, "r") as f:
                canary_count = sum(1 for l in f if l.strip())

        return jsonify({
            "deception_enabled": _get_deception_policy().get("deception_enabled", True),
            "activation_threshold": _get_deception_policy().get("activation_threshold", 0.55),
            "full_decoy_threshold": _get_deception_policy().get("full_decoy_threshold", 0.75),
            "canaries_minted": canary_count,
            "description": (
                "Mirage serves synthetic decoy patient records to confirmed attackers. "
                "Each record carries a canary token. If a token surfaces in a data breach "
                "disclosure, the breach is traced back to this deployment."
            ),
        })



    # --- Deception safety: the headline claim, with the numbers behind it -------------------------------------
    @app.route("/api/deception/safety")
    @require_auth()
    def api_deception_safety():
        """What bounds how often a legitimate session is shown decoy data: the alpha setting, whether the
        gate is calibrated on this installation, the clinical exemptions, what has happened live, and the
        rate measured on the public CERT benchmark. Nothing here is estimated: a missing source says so."""
        policy = _get_deception_policy()
        gate = None
        gate_path = _p("models", "deception_gate.json")
        if os.path.exists(gate_path):
            try:
                with open(gate_path) as f:
                    gate = json.load(f)
            except (OSError, ValueError):
                gate = None
        live = {"flagged": 0, "none": 0, "noise_only": 0, "full": 0}
        sessions_path = _p("logs", "mirage_sessions.json")
        if os.path.exists(sessions_path):
            try:
                with open(sessions_path) as f:
                    for rec in json.load(f).values():
                        live["flagged"] += 1
                        mode = rec.get("mode", "none") if isinstance(rec, dict) else "none"
                        live[mode if mode in live else "none"] += 1
            except (OSError, ValueError, AttributeError):
                pass
        cert = None
        cert_path = _p("evaluation", "cert_sessions.json")
        if os.path.exists(cert_path):
            mtime = os.path.getmtime(cert_path)
            if _research_cache.get("mtime") != mtime:
                _research_cache.update(mtime=mtime, data=_research_summary(cert_path))
            try:
                dets = _research_cache["data"]["detectors"]
                name = next((k for k in dets if "xgb" in k.lower()), next(iter(dets)))
                row = next(r for r in dets[name]["rows"] if abs(float(r.get("alpha", -1)) - 0.01) < 1e-9)
                cert = {"detector": name, "alpha": 0.01, "legit_deceived": row["per_role"]["legit_deceived"],
                        "roles_above_alpha": row["per_role"]["roles_above_alpha"],
                        "per_role_worst_role": row["per_role"]["worst_role"], "shared_worst_role": row["shared"]["worst_role"]}
            except (StopIteration, KeyError, ValueError, TypeError):
                cert = None
        return jsonify({
            "deception_enabled": bool(policy.get("deception_enabled", True)),
            "gate": None if gate is None else {
                "alpha_noise": gate.get("alpha_noise"), "alpha_full": gate.get("alpha_full"),
                "n_cal": gate.get("n_cal"), "roles": len(gate.get("group_tau", {})),
                # A threshold of null means "infinite": too few legitimate sessions for this alpha, so nothing is deceived.
                "active": gate.get("tau_noise") is not None,
                "sessions_needed": max(0, math.ceil(1 / float(gate.get("alpha_noise") or 0.01)) - 1),
            },
            "fail_safe": gate is None or gate.get("tau_noise") is None,
            "never_deceived": {"safe_vlans": policy.get("safe_vlans", ["clinical"]), "allowlisted": len(policy.get("clinical_allowlist", []))},
            "live": live,
            "benchmark": cert,
        })



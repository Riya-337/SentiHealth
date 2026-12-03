"""
routes_incidents.py: incidents, triage and review, split out of dashboard.py.

  /api/alerts, /api/alerts/<id>/respond       pending authorisation challenges and the step-up decision
  /api/alerts/stasis, .../<id>/retroactive    expired challenges and their review
  /api/incidents[...], /api/entities/<ip>/... incident list, detail, report, timeline, snoozes
  /api/blocked/<ip>/release, /api/audit/reveal, /api/review, /api/ml/health
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from flask import Response, jsonify, request

import _paths
from incidents import (build_incidents, load_threats, incident_by_id, entity_timeline,
                       set_snooze, clear_snooze, load_snoozes)
from response_adapters import FirewallAdapter as _Firewall, status as _response_status
from anchoring import verify_anchors as _verify_anchors
from drift import drift_report as _drift_report


def register(app, d) -> None:
    """Add the routes to `app`. `d` is the dashboard module: its auth decorators, helpers and state are
    looked up on it at call time, so a test that replaces one of them (session store, lockout files) still
    applies to these routes."""
    @app.route("/api/alerts", methods=["GET"])
    @d._require_auth(admin_only=True)
    def api_list_alerts():
        """Return pending SSHA authorization challenges + recent alert queue."""
        from notifications.sentinel_notifier import list_pending

        pending = list_pending()

        recent_alerts = []
        if os.path.exists(d.ALERT_QUEUE):
            with open(d.ALERT_QUEUE, "r") as f:
                lines = [l.strip() for l in f if l.strip()]
            for line in reversed(lines[-50:]):
                try:
                    recent_alerts.append(json.loads(line))
                except Exception:
                    pass

        return jsonify({
            "pending_challenges": pending,
            "recent_alerts": recent_alerts[:20],
        })


    @app.route("/api/alerts/<incident_id>/respond", methods=["POST"])
    @d._rate_limit(30)
    @d._require_auth(admin_only=True)
    def api_respond_alert(incident_id: str):
        """Admin approves or denies a High-tier threat authorization challenge.
        Enforces step-up MFA confirmation: totp_code or code is required in body.
        """
        from notifications.sentinel_notifier import resolve_challenge

        data, err = d._json_body({"decision": (str, 8, True), "totp_code": (str, 16, False), "code": (str, 16, False)})
        if err:
            return err
        decision = data["decision"].upper()
        if decision not in ("YES", "IGNORE", "DENY"):
            return jsonify({"success": False, "message": "decision must be YES, IGNORE, or DENY"}), 400

        totp_code = (data.get("totp_code") or data.get("code") or "").strip()
        admin_user = request.session.get("username", "admin")
        users = d.load_users()
        admin_data = users.get(admin_user, {})

        if not totp_code or not d._verify_mfa_code(admin_user, totp_code, admin_data):
            return jsonify({
                "success": False,
                "message": "Step-up MFA authorization failed. Valid TOTP or backup recovery code is required.",
            }), 401

        resolved = resolve_challenge(incident_id, decision)
        if not resolved:
            return jsonify({
                "success": False,
                "message": "Challenge not found or already resolved.",
            }), 404

        print(
            f"\n[SENTINEL AUTH] Admin '{admin_user}' resolved challenge {incident_id[:8]} -> {decision} (MFA Verified)\n"

        )
        return jsonify({"success": True, "decision": decision, "incident_id": incident_id})

    @app.route("/api/alerts/stasis", methods=["GET"])
    @d._require_auth(admin_only=True)
    def api_stasis_list():
        """
        Return all challenges that expired (90s window elapsed) and were auto-locked.
        The admin can retroactively request forensics generation or dismiss them.
        """
        from notifications.sentinel_notifier import list_stasis
        items = list_stasis()
        return jsonify({"stasis": items})


    @app.route("/api/alerts/<incident_id>/retroactive", methods=["POST"])
    @d._rate_limit(30)
    @d._require_auth(admin_only=True)
    def api_retroactive_action(incident_id: str):
        """
        Admin retroactively acts on an auto-locked (stasis) threat.

        Body: {"action": "release" | "confirm"}

        release — Admin decides to restore access for this IP.
                  Removes the IP from blocked_ips.json, updates threat_log to
                  "admin_released", generates a forensic report, and pushes SSE.

        confirm — Admin confirms the auto-lock was correct; IP stays blocked.
                  Marks the challenge as reviewed and pushes SSE.
        """
        from notifications.sentinel_notifier import resolve_challenge, _read_challenges

        data, err = d._json_body({"action": (str, 16, True), "totp_code": (str, 16, True), "reason": (str, 300, False)})
        if err:
            return err
        action = data["action"].lower()
        if action not in ("release", "confirm"):
            return jsonify({"success": False, "message": "action must be 'release' or 'confirm'"}), 400
        admin = request.session.get("username", "unknown")
        # same step-up as the triage queue: undoing or confirming a block is a security decision
        if not d._verify_mfa_code(admin, data["totp_code"], d.load_users().get(admin, {})):
            return jsonify({"success": False, "message": "Step-up MFA failed."}), 401
        if not resolve_challenge(incident_id, "RELEASE" if action == "release" else "CONFIRM_BLOCK", allow_expired=True):
            return jsonify({"success": False, "message": "Stasis challenge not found or already reviewed."}), 404
        ip = (_read_challenges().get(incident_id, {}).get("metadata") or {}).get("ip", "")

        if action == "release":
            if not ip:
                return jsonify({"success": False, "message": "This older alert has no IP recorded; release the block from the triage queue."}), 409
            removed, fw = _release_ip(ip, admin, data.get("reason") or "released from stasis review")
            d._push_sse("stasis_resolved", {"incident_id": incident_id, "action": "released", "ip": ip, "reviewed_by": admin})
            return jsonify({"success": True, "action": "released", "ip": ip, "incident_id": incident_id, "removed_from_blocklist": removed})

        d._audit_admin("confirm_block", {"ip": ip, "incident_id": incident_id})
        d._push_sse("stasis_resolved", {"incident_id": incident_id, "action": "confirmed_block", "ip": ip, "reviewed_by": admin})
        d._log_to_file(f"[SENTINEL RETROACTIVE] Admin '{admin}' confirmed block on IP {ip or 'unknown'} (incident {incident_id[:8]})")
        return jsonify({"success": True, "action": "confirmed_block", "ip": ip, "incident_id": incident_id})

    @app.route("/api/incidents")
    @d._require_auth()
    def api_incidents():
        limit = max(1, min(int(request.args.get("limit", 100)), 500))
        labels = _incident_labels()
        incidents = [dict(i, label=labels.get(i["id"])) for i in build_incidents(load_threats())[:limit]]
        return jsonify({"incidents": incidents, "snoozes": load_snoozes()})


    @app.route("/api/incidents/<iid>")
    @d._require_auth()
    def api_incident(iid: str):
        inc = incident_by_id(iid)
        if not inc:
            return jsonify({"success": False, "message": "Incident not found."}), 404
        inc["timeline"] = entity_timeline(inc["ip"])
        return jsonify(inc)


    @app.route("/api/incidents/<iid>/report")
    @d._require_auth(admin_only=True)
    def api_incident_report(iid: str):
        """Self-contained HTML incident report (no external scripts), downloadable."""
        import html as _html
        inc = incident_by_id(iid)
        if not inc:
            return jsonify({"success": False, "message": "Incident not found."}), 404
        tl = entity_timeline(inc["ip"])
        rows = "".join(f"<tr><td>{_html.escape(t['t'][:19])}</td><td>{_html.escape(t['tier'])}</td><td>{t['score']:.3f}</td><td>{_html.escape(t['action'])}</td></tr>" for t in tl)
        feats = "".join(f"<li>{_html.escape(f['label'])}: {f['value']} (normal {f['normal_range'][0]}-{f['normal_range'][1]}), share {round(f['share'] * 100)} %</li>" for f in inc.get("top_features") or [])
        doc = f"""<!doctype html><html><head><meta charset="utf-8"><title>SentiHealth incident {iid}</title>
<style>body{{font-family:-apple-system,Segoe UI,sans-serif;margin:32px;color:#111}}table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:4px 8px;font-size:13px}}h1{{font-size:20px}}</style></head><body>
<h1>SentiHealth incident report</h1>
<p><b>Incident</b> {iid} &nbsp; <b>Source IP</b> {_html.escape(inc['ip'])} &nbsp; <b>Users</b> {_html.escape(', '.join(inc['users']) or '-')}</p>
<p><b>Window</b> {_html.escape(inc['start'])} to {_html.escape(inc['end'])} ({inc['n_events']} events) &nbsp; <b>Peak</b> {_html.escape(inc['peak_tier'])} {inc['peak_score']:.3f} &nbsp; <b>Status</b> {_html.escape(inc['status'])} &nbsp; <b>Blocked now</b> {'yes' if inc['blocked'] else 'no'}</p>
<p><b>Explanation of the peak event</b><br>{_html.escape(inc.get('reason') or '-')}</p>
<ul>{feats}</ul>
<h2>Timeline</h2><table><tr><th>Time (UTC)</th><th>Tier</th><th>Score</th><th>Action</th></tr>{rows}</table>
<p style="color:#666;font-size:12px">Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')} by {_html.escape(request.session.get('username', ''))}. Detection results are produced by the SentiHealth models; see evaluation/REPORT.md for their measured accuracy.</p>
</body></html>"""
        d._audit_admin("incident_report", {"incident_id": iid, "ip": inc["ip"]})
        return Response(doc, mimetype="text/html", headers={"Content-Disposition": f'attachment; filename="sentihealth_incident_{iid}.html"'})


    @app.route("/api/entities/<ip>/timeline")
    @d._require_auth()
    def api_entity_timeline(ip: str):
        return jsonify({"ip": ip, "timeline": entity_timeline(ip), "snooze": load_snoozes().get(ip)})


    @app.route("/api/entities/<ip>/snooze", methods=["POST", "DELETE"])
    @d._rate_limit(30)
    @d._require_auth(admin_only=True)
    def api_snooze(ip: str):
        if request.method == "DELETE":
            removed = clear_snooze(ip)
            d._audit_admin("unsnooze", {"ip": ip})
            return jsonify({"success": True, "removed": removed})
        data, err = d._json_body({"hours": (float, 72, True), "reason": (str, 300, True)})
        if err:
            return err
        entry = set_snooze(ip, data["hours"], data["reason"], request.session.get("username", "unknown"))
        d._audit_admin("snooze", {"ip": ip, "hours": data["hours"], "reason": data["reason"]})
        d._push_sse("snooze_changed", {"ip": ip, "snooze": entry})
        return jsonify({"success": True, "snooze": entry})


    def _release_ip(ip: str, admin: str, reason: str) -> tuple[bool, dict]:
        """Unblock an IP: blocklist entry removed, its latest blocking threat entry marked admin_released,
        firewall rule removed, audit block written. Shared by the triage queue and the stasis panel."""
        removed = False
        if os.path.exists(d.BLOCKED_IPS):
            with open(d.BLOCKED_IPS, "r", encoding="utf-8") as f:
                lines = [l for l in f if l.strip()]
            keep = []
            for l in lines:
                try:
                    if json.loads(l).get("ip") == ip:
                        removed = True
                        continue
                except json.JSONDecodeError:
                    pass
                keep.append(l if l.endswith("\n") else l + "\n")
            with open(d.BLOCKED_IPS, "w", encoding="utf-8") as f:
                f.writelines(keep)
        if os.path.exists(d.THREAT_LOG):
            with open(d.THREAT_LOG, "r", encoding="utf-8") as f:
                all_lines = f.readlines()
            changed = False
            for i in range(len(all_lines) - 1, -1, -1):
                if not all_lines[i].strip():
                    continue
                try:
                    entry = json.loads(all_lines[i])
                except json.JSONDecodeError:
                    continue
                if entry.get("ip") == ip and entry.get("action") in ("blocked", "auto-locked", "forensics_generated", "pending"):
                    entry["action"] = "admin_released"
                    entry["reviewed_by"] = admin
                    entry["reviewed_at"] = datetime.now(timezone.utc).isoformat()
                    all_lines[i] = json.dumps(entry) + "\n"
                    changed = True
                    break
            if changed:
                with open(d.THREAT_LOG, "w", encoding="utf-8") as f:
                    f.writelines(all_lines)
        fw = _Firewall().unblock_ip(ip, reason=f"released by {admin}: {reason}")
        d._audit_admin("release_block", {"ip": ip, "reason": reason, "firewall": fw.get("detail", "")})
        d._push_sse("block_released", {"ip": ip, "by": admin})
        d._log_to_file(f"[RELEASE] '{admin}' released block on {ip}: {reason}")
        return removed, fw


    @app.route("/api/blocked/<ip>/release", methods=["POST"])
    @d._rate_limit(30)
    @d._require_auth(admin_only=True)
    def api_release_block(ip: str):
        """Undo a block from the dashboard. Step-up MFA, reason recorded, chain block written."""
        data, err = d._json_body({"totp_code": (str, 16, True), "reason": (str, 300, False)})
        if err:
            return err
        admin = request.session.get("username", "admin")
        if not d._verify_mfa_code(admin, data["totp_code"], d.load_users().get(admin, {})):
            return jsonify({"success": False, "message": "Step-up MFA failed."}), 401
        removed, fw = _release_ip(ip, admin, data.get("reason", ""))
        return jsonify({"success": True, "ip": ip, "removed_from_blocklist": removed, "firewall": fw})


    @app.route("/api/audit/reveal", methods=["POST"])
    @d._rate_limit(60)
    @d._require_auth()
    def api_reveal():
        """The dashboard shows identifiers pseudonymised; revealing one is itself an audited event."""
        data, err = d._json_body({"identifier": (str, 128, True), "context": (str, 128, False)})
        if err:
            return err
        d._audit_admin("reveal_identifier", {"identifier": data["identifier"], "context": data.get("context", "")})
        return jsonify({"success": True})


    def _incident_labels() -> dict:
        """incident id -> analyst label, from the retraining queue (one label per incident)."""
        try:
            with open(_paths.RETRAINING_QUEUE) as f:
                return {e.get("incident_id"): e.get("label") for e in json.load(f) if e.get("incident_id")}
        except (OSError, json.JSONDecodeError):
            return {}


    @app.route("/api/review", methods=["POST"])
    @d._rate_limit(30)
    @d._require_auth(admin_only=True)
    def api_review():
        """Analyst label for an incident -> retraining queue (core/review_queue.py applies the poisoning check)."""
        data, err = d._json_body({"incident_id": (str, 32, True), "label": (str, 16, True), "note": (str, 300, False)})
        if err:
            return err
        if data["label"] not in ("benign", "attack"):
            return jsonify({"success": False, "message": "label must be 'benign' or 'attack'."}), 400
        inc = incident_by_id(data["incident_id"])
        if not inc:
            return jsonify({"success": False, "message": "Incident not found."}), 404
        done = _incident_labels().get(inc["id"])
        if done:
            return jsonify({"success": False, "message": f"Already labelled '{done}'."}), 409
        peak = next((e for e in load_threats() if e.get("ip") == inc["ip"] and e.get("timestamp") == inc.get("peak_timestamp")), {})
        entry = {
            "source": "dashboard", "incident_id": inc["id"], "ip": inc["ip"], "label": data["label"],
            "tier_label": 0 if data["label"] == "benign" else 2, "model_tier": inc["peak_tier"], "score": inc["peak_score"],
            "features": peak.get("feature_values", {}), "note": data.get("note", ""),
            "by": request.session.get("username", "unknown"), "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        os.makedirs(_paths.RETRAINING_DIR, exist_ok=True)
        queue = []
        if os.path.exists(_paths.RETRAINING_QUEUE):
            try:
                queue = json.load(open(_paths.RETRAINING_QUEUE))
            except (json.JSONDecodeError, OSError):
                queue = []
        queue.append(entry)
        with open(_paths.RETRAINING_QUEUE, "w", encoding="utf-8") as f:
            json.dump(queue, f, indent=2)
        d._audit_admin("analyst_label", {"incident_id": inc["id"], "ip": inc["ip"], "label": data["label"]})
        return jsonify({"success": True, "queued": len(queue)})


    @app.route("/api/ml/health")
    @d._require_auth(admin_only=True)
    def api_ml_health():
        return jsonify({"drift": _drift_report(), "anchors": _verify_anchors(), "response": _response_status()})

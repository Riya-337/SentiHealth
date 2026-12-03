"""
routes_events.py: live state, event stream and health, split out of dashboard.py.

  GET /api/status, /api/metrics     system state (threat table, counts, chain status) and model metrics
  GET /api/shap/<file>              SHAP chart images (admin)
  GET /api/stream                   server-sent events; the two watchers below feed it
  GET /healthz, /api/healthz        liveness
"""
from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone

from flask import Response, jsonify, request, send_file, stream_with_context

from _paths import p as _p


def get_system_state(THREAT_LOG: str, BLOCKED_IPS: str) -> dict:
    """The paths are passed in by the dashboard, which owns them."""
    status = "NORMAL"
    threats = []
    blocked_count = 0
    blockchain_status = "INTACT"

    all_tier_counts = {"High": 0, "Medium": 0, "Low": 0}
    total_threat_count = 0

    if os.path.exists(THREAT_LOG):
        with open(THREAT_LOG, "r") as f:
            lines = [json.loads(line) for line in f if line.strip()]

        # Count ALL entries for the real totals shown in the donut chart
        total_threat_count = len(lines)
        for entry in lines:
            t = entry.get("tier", "")
            if t in all_tier_counts:
                all_tier_counts[t] += 1

        # Only send the 50 most-recent entries to the table
        threats = list(reversed(lines))[:50]
        if threats and threats[0]["action"] == "pending":
            status = "LOCKDOWN"
        elif threats:
            status = "THREAT"

        # Badge pending-count per IP for the table
        pending_counts: dict[str, int] = {}
        for t in threats:
            if t["action"] == "pending":
                pending_counts[t["ip"]] = pending_counts.get(t["ip"], 0) + 1
        for t in threats:
            if t["action"] == "pending" and pending_counts.get(t["ip"], 0) > 1:
                t["display_action"] = f"pending x{pending_counts[t['ip']]}"
            else:
                t["display_action"] = t["action"]
            # Expose SHAP chart as a URL the frontend can fetch (auth-gated)
            shap_file = t.get("shap_file", "")
            t["shap_url"] = f"/api/shap/{shap_file}" if shap_file else ""

    if os.path.exists(BLOCKED_IPS):
        with open(BLOCKED_IPS, "r") as f:
            blocked_count = sum(1 for line in f if line.strip())

    # Same check the responder runs before acting (primary, replica, replication), so the card says
    # COMPROMISED exactly when automated responses are halted.
    try:
        from self_healing_responder import chain_status
        intact, chain_detail = chain_status()
        blockchain_status = "INTACT" if intact else "COMPROMISED"
    except Exception as e:
        blockchain_status, chain_detail = "UNKNOWN", str(e)

    return {
        "status": status,
        "threats": threats,
        "blocked_count": blocked_count,
        "blockchain_status": blockchain_status,
        "blockchain_detail": chain_detail,
        "total_threat_count": total_threat_count,
        "all_tier_counts": all_tier_counts,
    }


def start_challenge_watcher(_push_sse):
    """
    Background thread: watches logs/ssha_challenges.json for new pending
    authorization challenges and pushes a 'high_alert' SSE event to every
    connected admin browser so they see an instant toast — no page refresh needed.
    """
    from notifications.sentinel_notifier import _read_challenges

    seen_ids: set = set()

    def _watch():
        while True:
            time.sleep(2)
            try:
                challenges = _read_challenges()
                for iid, ch in challenges.items():
                    if iid in seen_ids:
                        continue
                    seen_ids.add(iid)
                    if ch.get("status") == "pending":
                        _push_sse("high_alert", {
                            "incident_id": iid,
                            "prompt": ch.get("prompt", "High-tier threat — Admin decision required."),
                            "timestamp": ch.get("timestamp", ""),
                            "timeout_sec": ch.get("timeout_sec", 90),
                        })
            except Exception:
                pass

    threading.Thread(target=_watch, daemon=True).start()


def start_threat_log_watcher(_push_sse, THREAT_LOG: str):
    """
    Background thread: tail-follows logs/threat_log.json and pushes a
    'threat_update' SSE event to every connected browser the instant
    live_sentinel.py writes a new scored event — no 5-second poll lag.
    """
    _THREAT_LOG = THREAT_LOG

    def _watch():
        pos = 0
        # Start at EOF — only forward events that arrive after dashboard boot
        if os.path.exists(_THREAT_LOG):
            with open(_THREAT_LOG, "rb") as _f:
                _f.seek(0, 2)
                pos = _f.tell()

        while True:
            time.sleep(0.8)
            try:
                if not os.path.exists(_THREAT_LOG):
                    continue
                with open(_THREAT_LOG, "r", encoding="utf-8") as f:
                    f.seek(pos)
                    chunk = f.read()
                    pos = f.tell()
                for line in chunk.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                        # Attach a shap_url so the frontend can fetch it right away
                        shap_file = entry.get("shap_file", "")
                        entry["shap_url"] = f"/api/shap/{shap_file}" if shap_file else ""
                        _push_sse("threat_update", entry)
                    except Exception:
                        pass
            except Exception:
                pass

    threading.Thread(target=_watch, daemon=True).start()


def register(app, d) -> None:
    """Add the routes to `app`. `d` is the dashboard module: its auth decorators, helpers and state are
    looked up on it at call time, so a test that replaces one of them (session store, lockout files) still
    applies to these routes."""
    @app.route("/api/status")
    @d._require_auth()
    def api_status():
        """
        Real IP addresses and threat data -- authenticated admins only.
        This is the custodian gate: unauthenticated callers receive 401.
        """
        state = d.get_system_state()

        # Ensure these keys are always present even if an older cached module
        # omitted them — compute directly here as a safety net.
        if "total_threat_count" not in state or "all_tier_counts" not in state:
            _all_tiers = {"High": 0, "Medium": 0, "Low": 0}
            _total = 0
            if os.path.exists(d.THREAT_LOG):
                with open(d.THREAT_LOG, "r") as _f:
                    _lines = [json.loads(_l) for _l in _f if _l.strip()]
                _total = len(_lines)
                for _e in _lines:
                    _t = _e.get("tier", "")
                    if _t in _all_tiers:
                        _all_tiers[_t] += 1
            state["total_threat_count"] = _total
            state["all_tier_counts"] = _all_tiers

        return jsonify(state)


    @app.route("/api/metrics")
    @d._require_auth()
    def api_metrics():
        metrics_file = _p("evaluation", "evaluation_metrics.json")
        if not os.path.exists(metrics_file):
            return jsonify([])
        with open(metrics_file, "r") as f:
            return jsonify(json.load(f))

    @app.route("/healthz")
    @app.route("/api/healthz")   # same answer under /api, which every proxy and the dev server already forward
    def healthz():
        return jsonify({"status": "ok", "service": "dashboard", "time": datetime.now(timezone.utc).isoformat(timespec="seconds")})

    @app.route("/api/shap/<filename>")
    @d._require_auth(admin_only=True)
    def api_shap_image(filename: str):
        """Serve a SHAP PNG chart to authenticated admins only."""
        # Sanitize: only allow simple filenames, no path traversal
        if "/" in filename or "\\" in filename or ".." in filename:
            return jsonify({"error": "invalid filename"}), 400
        path = _p("logs", filename)
        if not os.path.exists(path):
            return jsonify({"error": "not found"}), 404
        return send_file(path, mimetype="image/png")

    @app.route("/api/stream")
    @d._require_auth()
    def api_stream():
        """Server-Sent Events stream for real-time alerts pushed to the dashboard."""
        import queue

        q: queue.Queue = queue.Queue()
        with d._sse_lock:
            d._sse_clients.append(q)

        def generate():
            try:
                yield "event: connected\ndata: {}\n\n"
                while True:
                    try:
                        msg = q.get(timeout=30)
                        yield msg
                    except Exception:
                        yield "event: heartbeat\ndata: {}\n\n"
            finally:
                with d._sse_lock:
                    try:
                        d._sse_clients.remove(q)
                    except ValueError:
                        pass

        return Response(
            stream_with_context(generate()),
            content_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

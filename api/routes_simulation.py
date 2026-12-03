"""
routes_simulation.py: tabletop attack simulations and the guided demo, split out of dashboard.py.

  POST /api/admin/simulate/<name>   run one bundled simulator (brute_force, ddos, exfiltration, port_scan)
  POST /api/admin/simulate/demo     run all four one after the other (about 5 minutes)
  GET  /api/admin/simulate/status   progress of the demo and which simulators are running

All routes are admin-only and rate limited, and every start is written to the audit log. The sentinel must
run with SENTIHEALTH_TEST_MODE=1 to score the simulators' events.
"""
from __future__ import annotations

import os
import sys
import threading
from datetime import datetime, timezone

from flask import jsonify

from _paths import PROJECT_ROOT as _PROJECT_ROOT, p as _p

_SIMULATIONS = {"brute_force", "ddos", "exfiltration", "port_scan"}
_running_sims: dict = {}   # name -> Popen; one run of each simulation at a time


# --- Guided demo: the four simulators one after the other, with a status the dashboard polls -------------
_DEMO_ORDER = ["brute_force", "port_scan", "ddos", "exfiltration"]
_DEMO_STEP_TIMEOUT_S = 150
_demo: dict = {"running": False, "current": None, "done": [], "failed": [], "started_at": None, "finished_at": None}
_demo_lock = threading.Lock()


def _run_demo() -> None:
    import subprocess
    for name in _DEMO_ORDER:
        with _demo_lock:
            _demo["current"] = name
        script = _p("attack_scripts", f"{name}.py")
        try:
            proc = subprocess.Popen([sys.executable, script], cwd=_PROJECT_ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _running_sims[name] = proc
            proc.wait(timeout=_DEMO_STEP_TIMEOUT_S)
            ok = proc.returncode == 0
        except subprocess.TimeoutExpired:
            proc.kill()
            ok = False
        except OSError:
            ok = False
        with _demo_lock:
            _demo["done" if ok else "failed"].append(name)
    with _demo_lock:
        _demo.update(running=False, current=None, finished_at=datetime.now(timezone.utc).isoformat())


def register(app, *, require_auth, rate_limit, audit_admin) -> None:
    """Add the routes to `app`; the decorators and the audit writer are the dashboard's own."""
    @app.route("/api/admin/simulate/<name>", methods=["POST"])
    @rate_limit(5)
    @require_auth(admin_only=True)
    def api_simulate(name: str):
        """Tabletop mode: run one of the bundled attack simulators against this installation.
        The sentinel must run with SENTIHEALTH_TEST_MODE=1 to accept the simulator's events."""
        import subprocess
        if name not in _SIMULATIONS:
            return jsonify({"success": False, "message": f"unknown simulation; choose one of {sorted(_SIMULATIONS)}"}), 400
        script = _p("attack_scripts", f"{name}.py")
        if not os.path.exists(script):
            return jsonify({"success": False, "message": "simulator script missing"}), 404
        running = _running_sims.get(name)
        if running is not None and running.poll() is None:
            return jsonify({"success": False, "message": f"{name} is already running (about 75 s per run); wait for it to finish."}), 409
        try:
            _running_sims[name] = subprocess.Popen([sys.executable, script], cwd=_PROJECT_ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            return jsonify({"success": False, "message": str(exc)}), 500
        audit_admin("tabletop_simulation", {"simulation": name})
        return jsonify({"success": True, "started": name, "note": "the sentinel must run with SENTIHEALTH_TEST_MODE=1 to score these events"})


    @app.route("/api/admin/simulate/demo", methods=["POST"])
    @rate_limit(3)
    @require_auth(admin_only=True)
    def api_simulate_demo():
        """Run brute force, port scan, DDoS and exfiltration one after the other (about 5 minutes in all)."""
        with _demo_lock:
            if _demo["running"]:
                return jsonify({"success": False, "message": "The demo is already running."}), 409
            if any(p.poll() is None for p in _running_sims.values()):
                return jsonify({"success": False, "message": "A simulation is still running; wait for it to finish."}), 409
            _demo.update(running=True, current=None, done=[], failed=[], started_at=datetime.now(timezone.utc).isoformat(), finished_at=None)
        threading.Thread(target=_run_demo, daemon=True).start()
        audit_admin("tabletop_demo", {"order": _DEMO_ORDER})
        return jsonify({"success": True, "order": _DEMO_ORDER})


    @app.route("/api/admin/simulate/status")
    @require_auth(admin_only=True)
    def api_simulate_status():
        with _demo_lock:
            demo = dict(_demo, done=list(_demo["done"]), failed=list(_demo["failed"]), order=_DEMO_ORDER)
        running = sorted(n for n, p in _running_sims.items() if p.poll() is None)
        return jsonify({"demo": demo, "running": running})



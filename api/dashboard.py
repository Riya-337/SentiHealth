"""
SentiHealth Dashboard -- Flask backend.

Changes from original:
  - Telegram poller removed entirely.  OTP is printed to server console
    (the on-prem out-of-band channel) and exposed via the SSHA SSE stream.
  - Auth token is tracked server-side so admin-only endpoints can be protected.
  - /api/status and /api/metrics require a valid session token so that real
    IP addresses and threat data are only visible to authenticated admins.
    (Custodian principle: authenticated disclosure, not pseudonymized obscurity.)
  - /api/alerts   -- list pending SSHA authorization challenges (admin only).
  - /api/alerts/<id>/respond -- admin approve/deny a High-tier threat (admin only).
  - /api/admin/users -- list + approve/reject pending registrations (admin only).
  - /api/stream   -- SSE stream for real-time alert pushes to the dashboard.
  - Mirage deception status exposed at /api/deception/status (admin only).
"""

import hashlib
import math
import hmac as _hmac
import json
import os
import re
import sys
import random
import secrets
import threading
import time
from functools import wraps
from datetime import datetime, timedelta, timezone

# Ensure project root is on sys.path so _paths and sibling modules are importable
# from any working directory the user launches this script from.
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # this file lives one level below the root
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

# Load .env so TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID are available for TelegramNotifier
try:
    from dotenv import load_dotenv as _load_dotenv
    _load_dotenv(os.path.join(_PROJECT_ROOT, ".env"))
except ImportError:
    pass

import auth_helpers as _ah
from auth_helpers import (   # re-exported: tests, scripts/admin_mfa_recovery.py and the route modules use these names here
    pyotp, _HAS_PYOTP, _hash_password, _check_password, _generate_totp_secret, _hash_backup_code,
    _generate_backup_codes, _enrol_mfa, _needs_setup, DEFAULT_ADMIN_PASSWORD,
)


from notifications import get_notifier as _get_notifier

from _paths import (
    LOGS_DIR, DATA_DIR, CONFIG_DIR, USERS_FILE, AUDIT_CHAIN,
    THREAT_LOG, BLOCKED_IPS, EVENTS_LOG, CHALLENGES_FILE,
    ALERT_QUEUE, CANARY_LOG, TAMPER_ALERTS, LOCKED_ACCOUNTS, p as _p,
)



from flask import Flask, Response, jsonify, request, send_file, stream_with_context

try:
    from flask_cors import CORS
    _has_cors = True
except ImportError:
    _has_cors = False



# ---------------------------------------------------------------------------
# App init
# ---------------------------------------------------------------------------

app = Flask(__name__)
# Behind a reverse proxy or tunnel every request arrives from the proxy's address, so the per-IP rate
# limits and lockouts would treat all users as one. Set SENTIHEALTH_TRUSTED_PROXY_HOPS to the number of
# proxies in front of this app (1 for nginx or ngrok) to read the client address from X-Forwarded-For.
# Leave it at 0 when clients connect directly: the header is then ignored, so it cannot be forged.
_PROXY_HOPS = int(os.environ.get("SENTIHEALTH_TRUSTED_PROXY_HOPS", "0") or 0)
if _PROXY_HOPS > 0:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_PROXY_HOPS)
# Browsers may call the API only from these origins (the dashboard's dev server, a local build, and
# whatever SENTIHEALTH_ALLOWED_ORIGINS adds, e.g. the Vercel site). No wildcard.
_ALLOWED_ORIGINS = [o.strip() for o in os.environ.get(
    "SENTIHEALTH_ALLOWED_ORIGINS",
    "http://localhost:8000,http://127.0.0.1:8000,http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173",
).split(",") if o.strip()]
if _has_cors:
    CORS(app, resources={r"/api/*": {"origins": _ALLOWED_ORIGINS}}, supports_credentials=False)

# ---------------------------------------------------------------------------
# Session store  (token -> {username, role, is_admin, created_at})
# ---------------------------------------------------------------------------

# Sessions are stored (hashed) in SQLite, so they survive restarts and are shared between worker
# processes. 8 h absolute lifetime, 30 min idle timeout. See security/sessions.py.
from sessions import SessionStore as _SessionStore
_session_store = _SessionStore()


def _create_session(username: str, is_admin: bool) -> str:
    return _session_store.create(username, is_admin)


def _get_session(token: str) -> dict | None:
    return _session_store.get(token)


# ---------------------------------------------------------------------------
# Per-IP rate limiting for API routes and a small JSON body validator
# ---------------------------------------------------------------------------
_MAX_PENDING_REGISTRATIONS = int(os.environ.get("SENTIHEALTH_MAX_PENDING_REGISTRATIONS", "25"))
def _rate_limit_db() -> str:
    import _paths
    return _paths.APP_DB   # read at call time, so a test (or a deployment) can point it elsewhere


# Per-client request limits live in SQLite (security/rate_limit_store.py): they survive a restart and are
# shared by all workers. `_rl_buckets.clear()` forgets them (used by the tests).
from rate_limit_store import RateLimitStore as _RateLimitStore
_rl_buckets = _RateLimitStore(_rate_limit_db)


def _rate_limit(per_minute: int):
    """Allow at most per_minute calls of the decorated route per client IP, per minute."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not _rl_buckets.allow(f"{fn.__name__}|{request.remote_addr or '?'}", per_minute):
                return jsonify({"success": False, "message": "Too many requests; try again in a minute."}), 429
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def _json_body(spec: dict) -> tuple[dict | None, tuple | None]:
    """spec: {field: (type, limit, required)}. For str the limit is the max length, for numbers the
    max absolute value. Returns (clean_data, None) or (None, (response, status))."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, (jsonify({"success": False, "message": "A JSON object body is required."}), 400)
    out: dict = {}
    for name, (typ, limit, required) in spec.items():
        v = data.get(name)
        if v is None or (isinstance(v, str) and not v.strip() and required):
            if required:
                return None, (jsonify({"success": False, "message": f"'{name}' is required."}), 400)
            continue
        if typ is str:
            if not isinstance(v, str) or len(v) > limit:
                return None, (jsonify({"success": False, "message": f"'{name}' must be a string of at most {limit} characters."}), 400)
            out[name] = v.strip()
        elif typ is bool:
            if not isinstance(v, bool):
                return None, (jsonify({"success": False, "message": f"'{name}' must be true or false."}), 400)
            out[name] = v
        else:
            try:
                num = float(v)
            except (TypeError, ValueError):
                return None, (jsonify({"success": False, "message": f"'{name}' must be a number."}), 400)
            if abs(num) > limit:
                return None, (jsonify({"success": False, "message": f"'{name}' is out of range."}), 400)
            out[name] = num
    return out, None


def _require_auth(admin_only: bool = False):
    """Decorator factory.  Reads Bearer token from Authorization header."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            auth = request.headers.get("Authorization", "")
            token = auth[7:].strip() if auth.startswith("Bearer ") else ""
            # EventSource cannot set headers, so the stream route exchanges a one-time ticket
            # (issued to an authenticated session, valid 60 s) instead of putting the token in the URL.
            if not token and request.endpoint == "api_stream":
                token = _redeem_stream_ticket(request.args.get("ticket", "").strip())

            sess = _get_session(token)
            if sess is None:
                return jsonify({"success": False, "message": "Authentication required."}), 401
            if admin_only and not sess["is_admin"]:
                return jsonify({"success": False, "message": "Admin access required."}), 403
            request.session = sess
            return fn(*args, **kwargs)
        return wrapper
    return decorator


_stream_tickets: dict[str, tuple[str, float]] = {}   # ticket -> (session token, issued_at)
_stream_tickets_lock = threading.Lock()
STREAM_TICKET_TTL_SEC = 60


def _issue_stream_ticket(session_token: str) -> str:
    ticket = secrets.token_urlsafe(24)
    now = time.time()
    with _stream_tickets_lock:
        for t, (_tok, issued) in list(_stream_tickets.items()):
            if now - issued > STREAM_TICKET_TTL_SEC:
                _stream_tickets.pop(t, None)
        _stream_tickets[ticket] = (session_token, now)
    return ticket


def _redeem_stream_ticket(ticket: str) -> str:
    if not ticket:
        return ""
    with _stream_tickets_lock:
        entry = _stream_tickets.pop(ticket, None)   # single use
    if entry is None or time.time() - entry[1] > STREAM_TICKET_TTL_SEC:
        return ""
    return entry[0]


# Serialises MFA checks so a one-time backup code cannot be redeemed twice by parallel requests.
_mfa_lock = threading.Lock()


# ---------------------------------------------------------------------------
# TOTP & Backup Code MFA Helpers
# ---------------------------------------------------------------------------


def _verify_mfa_code(username: str, code: str, user: dict) -> bool:
    """Verify code against TOTP, backup recovery codes, or dynamic OTP."""
    code = code.strip()
    if not code:
        return False

    totp_secret = user.get("totp_secret")
    if totp_secret and _HAS_PYOTP:
        try:
            if pyotp.TOTP(totp_secret).verify(code, valid_window=1):
                return True
        except Exception:
            pass

    # Check emergency backup recovery codes (hashed)
    code_hash = _hash_backup_code(code)
    # Re-read the account under the caller's _mfa_lock: `user` was loaded before the lock, so a parallel request
    # that redeemed the same code a moment ago would still show it as unused (double redemption).
    users = load_users()
    backup_codes = list((users.get(username) or user).get("mfa_backup_codes", []))
    if code_hash in backup_codes:
        backup_codes.remove(code_hash)
        if username in users:
            users[username]["mfa_backup_codes"] = backup_codes
            save_users(users)
        print(f"[MFA] Backup recovery code redeemed for user '{username}'. {len(backup_codes)} codes remaining.")
        return True

    return False


# ---------------------------------------------------------------------------
# User store helpers
# ---------------------------------------------------------------------------

_users_lock = threading.Lock()


def _users_db_path() -> str:
    """The SQLite file next to the (legacy) users.json path: data/users.db."""
    return os.path.splitext(USERS_FILE)[0] + ".db"


def _log_tamper(msg: str) -> None:
    print(f"\033[91m{msg}\033[0m", flush=True)
    try:
        os.makedirs(LOGS_DIR, exist_ok=True)
        with open(TAMPER_ALERTS, "a") as af:
            af.write(f"{datetime.now(timezone.utc).isoformat()} -- {msg}\n")
    except OSError:
        pass


def _user_store():
    from scoring_matrix import SESSION_SECRET
    from user_store import UserStore
    store = UserStore(_users_db_path(), SESSION_SECRET, on_tamper=_log_tamper)
    n = store.import_json(USERS_FILE)   # one-time: accounts from the old users.json
    if n:
        print(f"[AUTH] Imported {n} account(s) from {USERS_FILE} into {_users_db_path()}.", flush=True)
    return store


def load_users() -> dict:
    with _users_lock:
        try:
            return _user_store().load()
        except Exception as e:
            print(f"[AUTH] Error loading users: {e}")
            return {}


def save_users(users: dict) -> bool:
    with _users_lock:
        try:
            _user_store().save(users)
            return True
        except Exception as e:
            print(f"[AUTH] Error saving users: {e}")
            return False


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(LOGS_DIR, exist_ok=True)
    users = load_users()
    migrated = False
    for _name, _u in users.items():   # one-time: hash any password still stored in plaintext
        if isinstance(_u, dict) and _u.get("password") and not str(_u["password"]).startswith("pbkdf2:"):
            _u["password"] = _hash_password(str(_u["password"]))
            migrated = True
    if migrated:
        save_users(users)
    if not users or "admin" not in users:
        totp_secret = _generate_totp_secret()
        raw_codes, hashed_codes = _generate_backup_codes(8)
        users["admin"] = {
            "password": _hash_password("adminpass123"),

            "role": "admin",
            "status": "approved",
            "access_code": None,
            "totp_secret": totp_secret,
            "mfa_backup_codes": hashed_codes,
        }
        save_users(users)
        print(
            f"\n[AUTH] Default admin created (username: admin  password: adminpass123 -- change it)\n"
            f"  TOTP Secret Key       : {totp_secret}\n"
            f"  Backup Recovery Codes : {', '.join(raw_codes)}\n",
            flush=True,
        )
    else:
        admin_user = users.get("admin")
        if admin_user and not admin_user.get("totp_secret"):
            totp_secret = _generate_totp_secret()
            raw_codes, hashed_codes = _generate_backup_codes(8)
            admin_user["totp_secret"] = totp_secret
            admin_user["mfa_backup_codes"] = hashed_codes
            users["admin"] = admin_user
            save_users(users)
            print(
                f"\n[AUTH] Initialized TOTP MFA for admin:\n"
                f"  TOTP Secret Key       : {totp_secret}\n"
                f"  Backup Recovery Codes : {', '.join(raw_codes)}\n",
                flush=True,
            )

    if _needs_setup(load_users()):
        token = _issue_setup_token()
        print(f"\n[SETUP] First run: open the website's /setup page and enter this one-time setup code:\n"
              f"        {token}\n", flush=True)


# ---------------------------------------------------------------------------
# SSE -- push real-time alerts to connected admin browsers
# ---------------------------------------------------------------------------

_sse_clients: list[object] = []
_sse_lock = threading.Lock()


def _push_sse(event_type: str, data: dict):
    """Append an event to all active SSE client queues."""
    import queue
    payload = f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
    with _sse_lock:
        for q in list(_sse_clients):
            try:
                q.put_nowait(payload)
            except Exception:
                pass



# ---------------------------------------------------------------------------
# Rate Limiting & Account Lockout Tracker (5 failed attempts in 15 mins)
# ---------------------------------------------------------------------------
from rate_limit_store import FailedAttemptStore as _FailedAttemptStore
from rate_limit_store import PendingLoginStore as _PendingLoginStore
_pending_logins = _PendingLoginStore(_rate_limit_db)    # password step passed, second factor still due
_failed_login_attempts = _FailedAttemptStore(_rate_limit_db)   # SQLite: survives a restart, shared by workers
_failed_attempts_lock = threading.Lock()
_MAX_FAILED_ATTEMPTS = 5
_LOCKOUT_WINDOW_SEC = 900  # 15 minutes
# Automatic lockouts lift on their own. A permanent one would let anyone lock the admin out by
# typing 5 wrong passwords (denial of service). Locks from the tiered responder have no expiry.
_LOCKOUT_DURATION_SEC = _LOCKOUT_WINDOW_SEC
_AUTO_LOCK_REASON = "Excessive failed authentication attempts"


def _read_lock_entries() -> list:
    """locked_accounts.json is a JSON array (written here) or JSON lines (self_healing_responder)."""
    if not os.path.exists(LOCKED_ACCOUNTS):
        return []
    with open(LOCKED_ACCOUNTS, "r", encoding="utf-8") as f:
        text = f.read().strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            return [e for e in json.loads(text) if isinstance(e, dict)]
        except json.JSONDecodeError:
            pass
    entries = []
    for line in text.splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(e, dict):
            entries.append(e)
    return entries


def _lock_expiry(entry: dict) -> datetime | None:
    """When an automatic lockout lifts; None for locks that stay until an admin removes them.
    An unreadable timestamp also gives None, so a damaged entry stays locked (fail closed)."""
    def parse(s: str) -> datetime:
        d = datetime.fromisoformat(s)
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    try:
        if entry.get("expires_at"):
            return parse(entry["expires_at"])
        # automatic lockouts written before expiry existed
        if str(entry.get("reason", "")).startswith(_AUTO_LOCK_REASON) and entry.get("locked_at"):
            return parse(entry["locked_at"]) + timedelta(seconds=_LOCKOUT_DURATION_SEC)
    except (TypeError, ValueError):
        return None
    return None


def _lock_active(entry: dict, now: datetime) -> bool:
    if entry.get("status") != "locked":
        return False
    expiry = _lock_expiry(entry)
    return expiry is None or now < expiry


def _is_rate_limited_or_locked(username: str, ip: str) -> tuple[bool, str]:
    """Check if username or IP is rate-limited / locked out."""
    now = time.time()

    # 1. Check locked_accounts.json file
    try:
        now_dt = datetime.now(timezone.utc)
        for entry in _read_lock_entries():
            if (entry.get("username") == username or entry.get("ip") == ip) and _lock_active(entry, now_dt):
                expiry = _lock_expiry(entry)
                if expiry is None:
                    return True, f"Account or IP '{username}' is locked. Contact administrator or use recovery."
                minutes = max(1, int((expiry - now_dt).total_seconds() // 60) + 1)
                return True, f"Account locked after 5 failed login attempts. Try again in {minutes} minute(s) or use recovery."
    except Exception:
        pass

    # 2. Check in-memory rolling window (5 failures in 15 mins)
    with _failed_attempts_lock:
        for key in (username, ip):
            if key:
                recent = _failed_login_attempts.recent(key, _LOCKOUT_WINDOW_SEC, now)
                if len(recent) >= _MAX_FAILED_ATTEMPTS:
                    _lock_account_persistent(username, ip, f"Excessive failed authentication attempts ({len(recent)} in 15m)")
                    return True, "Account locked due to 5 consecutive failed login attempts. Try again in 15 minutes or use recovery."
                    
    return False, ""


def _record_failed_attempt(username: str, ip: str):
    """Record a failed login/OTP attempt."""
    now = time.time()
    with _failed_attempts_lock:
        _failed_login_attempts.add((username, ip), now)


def _record_success_attempt(username: str, ip: str):
    """Clear failed attempts on successful login."""
    with _failed_attempts_lock:
        _failed_login_attempts.forget((username, ip))


def _lock_account_persistent(username: str, ip: str, reason: str):
    """Write lockout entry to locked_accounts.json and tamper_alerts.log."""
    try:
        now = datetime.now(timezone.utc)
        # expired automatic lockouts are dropped; every other entry is kept
        locked_list = [e for e in _read_lock_entries() if e.get("status") != "locked" or _lock_active(e, now)]

        existing = next((e for e in locked_list if e.get("username") == username and _lock_active(e, now)), None)
        if not existing:
            entry = {
                "username": username,
                "ip": ip,
                "status": "locked",
                "reason": reason,
                "locked_at": now.isoformat(),
                "expires_at": (now + timedelta(seconds=_LOCKOUT_DURATION_SEC)).isoformat(),
            }
            locked_list.append(entry)
            with open(LOCKED_ACCOUNTS, "w", encoding="utf-8") as f:
                json.dump(locked_list, f, indent=2)
                
            if os.path.exists(TAMPER_ALERTS):
                with open(TAMPER_ALERTS, "a", encoding="utf-8") as tf:
                    tf.write(f"[{datetime.now(timezone.utc).isoformat()}] ACCOUNT_LOCKOUT: {reason} for user '{username}' (IP: {ip})\n")
    except Exception as e:
        print(f"[ERROR] Failed to persist lockout: {e}")


@app.after_request
def apply_security_headers(response):
    """Apply strict security headers to all Flask responses."""
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self' ws: wss:; "
        "font-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response







def _audit_admin(action: str, payload: dict) -> None:
    """Append an HMAC-signed block for an administrative action to the audit chain."""
    try:
        from self_healing_responder import append_admin_block
        append_admin_block(action, payload, request.session.get("username", "unknown"))
    except Exception as exc:
        _log_to_file(f"[AUDIT] could not append admin block for {action}: {exc}")


def _setup_token_path() -> str:
    return _ah.setup_token_path(DATA_DIR)


def _issue_setup_token() -> str:
    return _ah.issue_setup_token(DATA_DIR)


def _setup_token_ok(candidate: str) -> bool:
    return _ah.setup_token_ok(DATA_DIR, candidate)


def get_system_state() -> dict:
    return _routes_events.get_system_state(THREAT_LOG, BLOCKED_IPS)


# Route groups live in api/routes_*.py. Each gets this module, so its helpers and state (session store,
# lockout files, rate limits) are looked up here at call time and tests can replace them in place.
import routes_auth as _routes_auth
import routes_events as _routes_events
import routes_incidents as _routes_incidents
import routes_research as _routes_research
import routes_simulation as _routes_simulation
import routes_evidence as _routes_evidence
_self = sys.modules[__name__]
_routes_auth.register(app, _self)
_routes_events.register(app, _self)
_routes_incidents.register(app, _self)
_routes_research.register(app, require_auth=_require_auth)
_routes_evidence.register(app, require_auth=_require_auth)
_routes_simulation.register(app, require_auth=_require_auth, rate_limit=_rate_limit, audit_admin=_audit_admin)
_get_deception_policy = _routes_research._get_deception_policy   # also used by the SSE stream



# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _log_to_file(msg: str) -> None:
    """Write a startup/status message directly to logs_dashboard.txt as UTF-8.
    Bypasses stdout so the file never gets PowerShell's UTF-16 LE encoding."""
    try:
        _lf_path = os.path.join(LOGS_DIR, "logs_dashboard.txt")
        os.makedirs(LOGS_DIR, exist_ok=True)
        with open(_lf_path, "a", encoding="utf-8") as _lf:
            _lf.write(msg + "\n")
    except Exception:
        pass


_bootstrapped = False


def bootstrap() -> None:
    """Start-up work that must happen once per process: create the users database and the one-time setup code,
    and start the event watchers. `python api/dashboard.py` calls it; a WSGI server (gunicorn in the container) must
    call it too: use api/wsgi.py, which does. Without it no setup code is issued and /api/setup/complete answers 403."""
    global _bootstrapped
    if _bootstrapped:
        return
    _bootstrapped = True
    init_db()
    _routes_events.start_challenge_watcher(_push_sse)
    _routes_events.start_threat_log_watcher(_push_sse, THREAT_LOG)


if __name__ == "__main__":
    bootstrap()
    _log_to_file("[DASHBOARD] SentiHealth Dashboard starting...")
    _log_to_file("[DASHBOARD] SSHA active -- no Telegram required.")
    _log_to_file("[DASHBOARD] OTP will appear below when admin logs in.")

    # A public tunnel is opt-in (SENTIHEALTH_NGROK=1): starting one silently exposed the dashboard and sent an alert on
    # every start. Behind the tunnel every client would look like 127.0.0.1 to the rate limits and lockouts, so one
    # trusted proxy hop is set unless SENTIHEALTH_TRUSTED_PROXY_HOPS says otherwise.
    try:
        if os.environ.get("SENTIHEALTH_NGROK", "0") != "1":
            raise ImportError("SENTIHEALTH_NGROK is not 1")
        from pyngrok import ngrok as _ngrok_lib, conf as _ngrok_conf
        _ngrok_token = os.environ.get("NGROK_AUTHTOKEN", "").strip()
        if _ngrok_token:
            _ngrok_conf.get_default().auth_token = _ngrok_token

        # NGROK_DOMAIN: the free static domain from the ngrok dashboard (e.g. my-name.ngrok-free.app).
        # With it the public URL never changes, so the Vercel VITE_API_BASE_URL setting stays valid.
        _ngrok_domain = os.environ.get("NGROK_DOMAIN", "").strip()
        if _ngrok_domain:
            _tunnel = _ngrok_lib.connect(5001, "http", domain=_ngrok_domain)
        else:
            _tunnel = _ngrok_lib.connect(5001, "http")
        _ngrok_url = _tunnel.public_url
        if not os.environ.get("SENTIHEALTH_TRUSTED_PROXY_HOPS"):
            from werkzeug.middleware.proxy_fix import ProxyFix as _PF
            app.wsgi_app = _PF(app.wsgi_app, x_for=1)

        _log_to_file(f"[NGROK] Public URL: {_ngrok_url}")
        print(f"\n{'='*60}", flush=True)
        print(f"  🌐  Backend public URL:", flush=True)
        print(f"      {_ngrok_url}", flush=True)
        print(f"  Set VITE_API_BASE_URL={_ngrok_url} in the Vercel project, then redeploy.", flush=True)
        print(f"{'='*60}\n", flush=True)

        try:
            _get_notifier().send_alert(
                f"🌐 DASHBOARD IS LIVE\n"
                f"Public URL: {_ngrok_url}\n"
                f"Open this link on any device to access the SentiHealth dashboard."
            )
        except Exception:
            pass

    except ImportError:
        print("[NGROK] no public tunnel (set SENTIHEALTH_NGROK=1 and install pyngrok to start one); backend reachable on this network only.", flush=True)
    except Exception as _ngrok_err:
        print(f"[NGROK] Tunnel not started: {_ngrok_err}", flush=True)

    # Local use: 127.0.0.1. In a container set SENTIHEALTH_BIND=0.0.0.0 and publish the port deliberately.
    app.run(port=5001, debug=False, host=os.environ.get("SENTIHEALTH_BIND", "127.0.0.1"))

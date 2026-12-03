"""
routes_auth.py: accounts and sessions, split out of dashboard.py.

  POST /api/auth/register, /login, /verify-otp, /logout      registration and two-step login
  GET  /api/setup/status, POST /api/setup/complete           first-run setup wizard
  GET  /api/admin/users, POST .../approve, .../reject        registration approval (admin)
  POST /api/admin/users/<name>/mfa/reset                     re-enrol an authenticator (admin)
  POST /api/stream/ticket                                    one-time ticket for the event stream
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone

import hmac as _hmac
from flask import jsonify, request



def register(app, d) -> None:
    """Add the routes to `app`. `d` is the dashboard module: its auth decorators, helpers and state are
    looked up on it at call time, so a test that replaces one of them (session store, lockout files) still
    applies to these routes."""
    @app.route("/api/auth/register", methods=["POST"])
    @d._rate_limit(5)
    def api_register():
        data, err = d._json_body({"username": (str, 64, True), "password": (str, 256, True)})
        if err:
            return err
        username = data["username"]
        password = data["password"]
        if not re.fullmatch(r"[A-Za-z0-9._@-]{3,64}", username):
            return jsonify({"success": False, "message": "Username: 3-64 letters, digits, . _ @ -"}), 400
        if len(password) < 10:
            return jsonify({"success": False, "message": "Password must be at least 10 characters."}), 400

        users = d.load_users()
        if username in users:
            return jsonify({"success": False, "message": "Username already exists."}), 400
        if sum(1 for u in users.values() if isinstance(u, dict) and u.get("status") == "pending") >= d._MAX_PENDING_REGISTRATIONS:
            return jsonify({"success": False, "message": "Too many registrations are waiting for approval. Ask the administrator."}), 429

        # Custodian: pseudonymize the requester IP before writing to the pending log
        try:
            from privacy.pseudonymize import tokenize as _tok
            logged_ip = _tok(request.remote_addr or "unknown")
        except Exception:
            logged_ip = "unknown"

        users[username] = {
            "password": d._hash_password(password),   # PBKDF2-HMAC-SHA256; never store plaintext
            "role": "user",
            "status": "pending",
            "access_code": None,
            "requested_at": datetime.now(timezone.utc).isoformat(),
            "request_ip_token": logged_ip,   # pseudonymized -- real IP not stored
        }
        d.save_users(users)

        # Notify all active admin dashboard sessions via SSE
        d._push_sse("registration_request", {
            "username": username,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        try:
            d._get_notifier().send_alert(
                f"📋 NEW ACCOUNT REQUEST\n"
                f"Username: {username}\n"
                f"Time: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n"
                f"→ Open the admin dashboard to approve or reject."
            )
        except Exception:
            pass

        print(
            f"\n[SENTINEL REGISTRATION] New request from '{username}' "

            f"(IP token: {logged_ip[:8]}...)\n"
            f"  -> Approve via dashboard /api/admin/users/{username}/approve\n"
        )
        return jsonify({
            "success": True,
            "message": "Registration submitted. Awaiting administrator approval via the dashboard.",
        })

    @app.route("/api/auth/login", methods=["POST"])
    @d._rate_limit(20)
    def api_login():
        data, err = d._json_body({"username": (str, 64, True), "password": (str, 256, True)})
        if err:
            return err
        username = data["username"]
        password = data["password"]
        client_ip = request.remote_addr or "127.0.0.1"

        # ── Check Rate Limiting & Account Lockout ─────────────────────────────
        is_locked, lock_msg = d._is_rate_limited_or_locked(username, client_ip)
        if is_locked:
            return jsonify({"success": False, "message": lock_msg}), 429

        users = d.load_users()
        if username not in users:
            d._record_failed_attempt(username, client_ip)
            return jsonify({"success": False, "message": "Invalid username or password."}), 401

        user = users[username]
        if not d._check_password(password, user["password"]):
            d._record_failed_attempt(username, client_ip)
            return jsonify({"success": False, "message": "Invalid username or password."}), 401


        if user["status"] == "pending":
            return jsonify({
                "success": False,
                "message": "Your registration is pending administrator approval.",
            }), 403
        if user["status"] == "rejected":
            return jsonify({
                "success": False,
                "message": "Your registration request was rejected by the administrator.",
            }), 403

        is_admin = (user.get("role") == "admin")
        d._pending_logins.mark(username)          # the password step passed: verify-otp is valid for 5 minutes

        # Every user, admin included, confirms with the authenticator app (or a one-time backup code).
        # No code is generated server-side: a code in logs or on a console would make the second factor
        # "can read the server's logs" instead of "holds the enrolled phone".
        return jsonify({
            "success": True,
            "stage": "otp",
            "username": username,
            "is_admin": is_admin,
            "otp_channel": "authenticator" if user.get("totp_secret") else "static_code",
        })


    @app.route("/api/auth/verify-otp", methods=["POST"])
    @d._rate_limit(20)
    def api_verify_otp():
        data, err = d._json_body({"username": (str, 64, True), "code": (str, 16, True)})
        if err:
            return err
        username = data["username"]
        code = data["code"]
        client_ip = request.remote_addr or "127.0.0.1"

        # ── Check Rate Limiting & Account Lockout ─────────────────────────────
        is_locked, lock_msg = d._is_rate_limited_or_locked(username, client_ip)
        if is_locked:
            return jsonify({"success": False, "message": lock_msg}), 429

        users = d.load_users()
        user = users.get(username)
        # The second factor is only valid right after the password step, for an approved account. One answer for
        # "unknown user", "no password step" and "not approved", so user names cannot be enumerated.
        if (not isinstance(user, dict) or user.get("status") != "approved" or not d._pending_logins.valid(username)):
            d._record_failed_attempt(username, client_ip)
            return jsonify({"success": False, "message": "Sign in again: enter your password first."}), 401

        is_admin = (user.get("role") == "admin")

        if is_admin and not user.get("totp_secret"):
            # An admin without an enrolled authenticator cannot log in (run the setup wizard or
            # scripts/admin_mfa_recovery.py); never fall back to a weaker factor.
            d._record_failed_attempt(username, client_ip)
            return jsonify({"success": False, "message": "No authenticator enrolled for this admin account."}), 401
        if user.get("totp_secret"):
            with d._mfa_lock:
                if not d._verify_mfa_code(username, code, user):
                    d._record_failed_attempt(username, client_ip)
                    return jsonify({"success": False, "message": "Invalid authenticator or backup code."}), 401
        else:
            expected = user.get("access_code")
            if not expected or not _hmac.compare_digest(str(expected), code):
                d._record_failed_attempt(username, client_ip)
                return jsonify({"success": False, "message": "Incorrect access code."}), 401

        d._pending_logins.consume(username)
        d._record_success_attempt(username, client_ip)
        token = d._create_session(username, is_admin)
        return jsonify({
            "success": True,
            "token": token,
            "username": username,
            "is_admin": is_admin,
            "client_ip": client_ip,  # the address the server saw; the browser cannot know its own IP
        })

    @app.route("/api/setup/status")
    @d._rate_limit(60)
    def api_setup_status():
        return jsonify({"needs_setup": d._needs_setup(d.load_users())})


    @app.route("/api/setup/complete", methods=["POST"])
    @d._rate_limit(5)
    def api_setup_complete():
        """First run only: set the admin password and show the authenticator QR + backup codes once.
        Refused as soon as the default password has been changed."""
        users = d.load_users()
        if not d._needs_setup(users):
            return jsonify({"success": False, "message": "Setup is already complete."}), 403
        data, err = d._json_body({"password": (str, 256, True), "setup_token": (str, 128, False)})
        if err:
            return err
        if not d._setup_token_ok(data.get("setup_token") or ""):
            return jsonify({"success": False, "message": "The setup code is missing or wrong. It is printed in the server's console when the server starts."}), 403
        if len(data["password"]) < 12 or data["password"] == d.DEFAULT_ADMIN_PASSWORD:
            return jsonify({"success": False, "message": "Choose a new password of at least 12 characters."}), 400
        admin = users.setdefault("admin", {"role": "admin", "status": "approved", "access_code": None})
        admin["password"] = d._hash_password(data["password"])
        enrol = d._enrol_mfa("admin", admin)
        admin["setup_complete"] = True
        admin["setup_at"] = datetime.now(timezone.utc).isoformat()
        d.save_users(users)
        try:
            os.remove(d._setup_token_path())   # one use only
        except OSError:
            pass
        d._log_to_file("[SETUP] Admin password set and TOTP enrolled through the setup wizard.")
        return jsonify({"success": True, **enrol})

    @app.route("/api/admin/users/<username>/mfa/reset", methods=["POST"])
    @d._rate_limit(10)
    @d._require_auth(admin_only=True)
    def api_admin_reset_mfa(username: str):
        """Re-enrol a user (lost phone). Shows a new QR once; old codes stop working."""
        users = d.load_users()
        if username not in users:
            return jsonify({"success": False, "message": "User not found."}), 404
        enrol = d._enrol_mfa(username, users[username])
        d.save_users(users)
        d._log_to_file(f"[MFA] '{request.session.get('username')}' reset MFA for '{username}'.")
        return jsonify({"success": True, "username": username, **enrol})


    @app.route("/api/auth/logout", methods=["POST"])
    @d._require_auth()
    def api_logout():
        auth = request.headers.get("Authorization", "")
        d._session_store.delete(auth[7:].strip() if auth.startswith("Bearer ") else "")
        return jsonify({"success": True})


    @app.route("/api/stream/ticket", methods=["POST"])
    @d._rate_limit(30)
    @d._require_auth()
    def api_stream_ticket():
        auth = request.headers.get("Authorization", "")
        return jsonify({"ticket": d._issue_stream_ticket(auth[7:].strip()), "ttl_sec": d.STREAM_TICKET_TTL_SEC})

    @app.route("/api/admin/users", methods=["GET"])
    @d._require_auth(admin_only=True)
    def api_admin_list_users():
        users = d.load_users()
        result = []
        for uname, udata in users.items():
            result.append({
                "username": uname,
                "role": udata.get("role", "user"),
                "status": udata.get("status", "unknown"),
                "requested_at": udata.get("requested_at", ""),
            })
        return jsonify(result)


    @app.route("/api/admin/users/<username>/approve", methods=["POST"])
    @d._require_auth(admin_only=True)
    def api_admin_approve_user(username: str):
        users = d.load_users()
        if username not in users:
            return jsonify({"success": False, "message": "User not found."}), 404
        if users[username]["status"] != "pending":
            return jsonify({"success": False, "message": f"User is already {users[username]['status']}."}), 400

        enrol = d._enrol_mfa(username, users[username])
        users[username]["status"] = "approved"
        users[username]["access_code"] = None
        d.save_users(users)

        admin = request.session.get("username", "unknown")
        print(f"\n[AUTH] Admin '{admin}' approved user '{username}'; TOTP enrolment generated (show the QR to the user in person).\n")
        d._push_sse("user_approved", {"username": username})

        try:
            d._get_notifier().send_alert(f"✅ ACCOUNT APPROVED\nUsername: {username}\nApproved by: {admin}\n→ The user must scan the enrolment QR shown on the admin dashboard.")
        except Exception:
            pass

        return jsonify({"success": True, "username": username, **enrol})


    @app.route("/api/admin/users/<username>/reject", methods=["POST"])
    @d._require_auth(admin_only=True)
    def api_admin_reject_user(username: str):
        users = d.load_users()
        if username not in users:
            return jsonify({"success": False, "message": "User not found."}), 404

        users[username]["status"] = "rejected"
        d.save_users(users)
        d._session_store.delete_user(username)      # a rejected account keeps no live session
        d._pending_logins.consume(username)
        admin = request.session.get("username", "unknown")
        print(f"\n[AUTH] Admin '{admin}' rejected user '{username}'.\n")

        try:
            d._get_notifier().send_alert(
                f"❌ ACCOUNT REJECTED\n"
                f"Username: {username}\n"
                f"Rejected by: {admin}"
            )
        except Exception:
            pass

        return jsonify({"success": True, "username": username})

import unittest
import json
import os
try:
    import pyotp
    HAS_PYOTP = True
except ImportError:
    HAS_PYOTP = False
    pyotp = None
from unittest.mock import patch

import sys
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

# Setup paths
os.makedirs('data', exist_ok=True)
os.makedirs('logs', exist_ok=True)


import tempfile

import dashboard as _dashboard
from dashboard import app, init_db, load_users, save_users, _hash_password, _generate_backup_codes

@unittest.skipUnless(HAS_PYOTP, "pyotp is not installed")
class TestMFA(unittest.TestCase):
    def setUp(self):
        # Lockouts go to a temporary file, never the real logs/locked_accounts.json; patch the module
        # this file's `app` came from (test_hardening reloads the dashboard module).
        self._tmp = tempfile.TemporaryDirectory()
        self._real_locked = _dashboard.LOCKED_ACCOUNTS
        _dashboard.LOCKED_ACCOUNTS = os.path.join(self._tmp.name, "locked_accounts.json")
        # Never touch the real user store or tamper log: save_users() below would replace the real
        # data/users.json (and its admin's authenticator secret). Patch the globals of the module the
        # imported functions belong to (test_hardening may have re-imported `dashboard` since).
        import _paths
        g = save_users.__globals__
        tmp_paths = {"USERS_FILE": os.path.join(self._tmp.name, "users.json"),
                     "USERS_HMAC_FILE": os.path.join(self._tmp.name, ".users.json.hmac"),
                     "TAMPER_ALERTS": os.path.join(self._tmp.name, "tamper_alerts.log")}
        self._real_globals = {k: g[k] for k in tmp_paths if k in g}
        self._real_paths = {k: getattr(_paths, k) for k in ("USERS_FILE", "TAMPER_ALERTS", "APP_DB")}
        # Deliberate change (2026-12-02): the rate-limit, failed-login and session tables used to be the real
        # data/app.db; point them at the temporary folder so running the tests cannot lock out a live dashboard.
        tmp_paths["APP_DB"] = os.path.join(self._tmp.name, "app.db")
        import sessions as _sessions_mod
        self._real_session_store = _dashboard._session_store
        _dashboard._session_store = _sessions_mod.SessionStore(tmp_paths["APP_DB"])
        g.update({k: v for k, v in tmp_paths.items() if k in g and k != "APP_DB"})
        for k in self._real_paths:
            setattr(_paths, k, tmp_paths[k])
        _dashboard._rl_buckets.clear()
        with _dashboard._failed_attempts_lock:
            _dashboard._failed_login_attempts.clear()

        self.app = app.test_client()
        self.app.testing = True

        # Initialize clean test user database
        self.totp_secret = pyotp.random_base32()
        self.raw_codes, self.hashed_codes = _generate_backup_codes(8)
        
        users = {
            "testadmin": {
                "password": _hash_password("adminpass123"),
                "role": "admin",
                "status": "approved",
                "totp_secret": self.totp_secret,
                "mfa_backup_codes": list(self.hashed_codes),
            }
        }
        save_users(users)

    def tearDown(self):
        import _paths
        _dashboard.LOCKED_ACCOUNTS = self._real_locked
        _dashboard._session_store = self._real_session_store
        save_users.__globals__.update(self._real_globals)
        for k, v in self._real_paths.items():
            setattr(_paths, k, v)
        self._tmp.cleanup()

    def _password_step(self, username="testadmin", password="adminpass123"):
        # Deliberate change (2026-12-02): verify-otp is only valid right after the password step, so the tests
        # that used to call it directly now log in first.
        r = self.app.post('/api/auth/login', json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200)
        return r

    def test_otp_without_the_password_step_is_refused(self):
        code = pyotp.TOTP(self.totp_secret).now()
        for name in ("testadmin", "nobody"):          # same answer for a real and an unknown user
            r = self.app.post('/api/auth/verify-otp', json={"username": name, "code": code})
            self.assertEqual(r.status_code, 401)
            self.assertNotIn("token", r.json)

    def test_otp_step_is_single_use_and_a_rejected_user_cannot_use_it(self):
        self._password_step()
        code = pyotp.TOTP(self.totp_secret).now()
        self.assertEqual(self.app.post('/api/auth/verify-otp', json={"username": "testadmin", "code": code}).status_code, 200)
        # the mark was consumed: the same code a second time, without a new password step, is refused
        self.assertEqual(self.app.post('/api/auth/verify-otp', json={"username": "testadmin", "code": code}).status_code, 401)
        users = load_users()
        users["testadmin"]["status"] = "rejected"
        save_users(users)
        r = self.app.post('/api/auth/login', json={"username": "testadmin", "password": "adminpass123"})
        self.assertEqual(r.status_code, 403)

    def test_mfa_totp_login_success(self):
        # 1. Login with password
        res1 = self.app.post('/api/auth/login', json={
            "username": "testadmin",
            "password": "adminpass123"
        })
        self.assertEqual(res1.status_code, 200)
        self.assertEqual(res1.json.get("stage"), "otp")

        # 2. Verify TOTP code
        totp = pyotp.TOTP(self.totp_secret)
        code = totp.now()
        res2 = self.app.post('/api/auth/verify-otp', json={
            "username": "testadmin",
            "code": code
        })
        self.assertEqual(res2.status_code, 200)
        self.assertTrue(res2.json.get("success"))
        self.assertIn("token", res2.json)

    def test_mfa_invalid_totp_rejection(self):
        # Login with valid password but invalid TOTP code
        res1 = self.app.post('/api/auth/login', json={
            "username": "testadmin",
            "password": "adminpass123"
        })
        self.assertEqual(res1.status_code, 200)

        res2 = self.app.post('/api/auth/verify-otp', json={
            "username": "testadmin",
            "code": "000000"
        })
        self.assertEqual(res2.status_code, 401)
        self.assertFalse(res2.json.get("success"))

    def test_mfa_backup_code_redemption(self):
        # Use first raw backup code
        backup_code = self.raw_codes[0]
        self._password_step()
        res = self.app.post('/api/auth/verify-otp', json={
            "username": "testadmin",
            "code": backup_code
        })
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json.get("success"))

        # Verify backup code is single-use and rejected on second attempt (after a fresh password step)
        self._password_step()
        res_repeat = self.app.post('/api/auth/verify-otp', json={
            "username": "testadmin",
            "code": backup_code
        })
        self.assertEqual(res_repeat.status_code, 401)

    @patch('notifications.sentinel_notifier.resolve_challenge')
    def test_step_up_mfa_on_challenge_response(self, mock_resolve):
        mock_resolve.return_value = True

        # Login to get valid session token
        self._password_step()
        totp = pyotp.TOTP(self.totp_secret)
        code = totp.now()
        login_res = self.app.post('/api/auth/verify-otp', json={
            "username": "testadmin",
            "code": code
        })
        token = login_res.json["token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Attempt response WITHOUT step-up TOTP code -> 401
        res_no_mfa = self.app.post('/api/alerts/inc_123/respond', headers=headers, json={
            "decision": "YES"
        })
        self.assertEqual(res_no_mfa.status_code, 401)
        self.assertIn("Step-up MFA authorization failed", res_no_mfa.json["message"])

        # 2. Attempt response WITH valid step-up TOTP code -> 200
        valid_totp = totp.now()
        res_with_mfa = self.app.post('/api/alerts/inc_123/respond', headers=headers, json={
            "decision": "YES",
            "totp_code": valid_totp
        })
        self.assertEqual(res_with_mfa.status_code, 200)
        self.assertTrue(res_with_mfa.json["success"])

    def test_users_db_tamper_detected_and_row_ignored(self):
        # Deliberate change: accounts moved from data/users.json (+ HMAC file) to SQLite (security/user_store.py).
        # The old assertion was: an edit to users.json writes "[USERS.JSON TAMPERING DETECTED]" to the tamper log.
        # Now a row edited straight in the database is reported AND left out (it used to be reported but still obeyed).
        import sqlite3
        from _paths import TAMPER_ALERTS
        save_users({"testadmin": {"role": "user"}, "other": {"role": "user"}})
        if os.path.exists(TAMPER_ALERTS):
            os.remove(TAMPER_ALERTS)

        # Out-of-band edit: promote a user to admin without going through the application
        conn = sqlite3.connect(_dashboard._users_db_path())
        conn.execute("UPDATE users SET record = ? WHERE username = 'testadmin'", (json.dumps({"role": "admin"}),))
        conn.commit()
        conn.close()

        users = load_users()
        self.assertNotIn("testadmin", users)          # the tampered row is not obeyed
        self.assertIn("other", users)                 # untouched rows still load
        with open(TAMPER_ALERTS, "r") as f:
            self.assertIn("[USERS DB TAMPERING DETECTED]", f.read())

    def test_old_users_json_is_imported_once(self):
        from _paths import USERS_FILE
        with open(USERS_FILE, "w") as f:
            json.dump({"legacy": {"role": "user", "password": "x"}}, f)
        os.remove(_dashboard._users_db_path())   # start from an empty database
        self.assertIn("legacy", load_users())
        self.assertTrue(os.path.exists(USERS_FILE + ".migrated"))
        self.assertFalse(os.path.exists(USERS_FILE))

    def test_mfa_recovery_writes_audit_chain(self):
        import tempfile
        import self_healing_responder
        import scripts.admin_mfa_recovery
        import _paths

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_chain = os.path.join(tmpdir, "audit_chain.json")
            tmp_replica = os.path.join(tmpdir, "audit_chain_replica.json")

            with patch.object(_paths, 'AUDIT_CHAIN', tmp_chain), \
                 patch.object(_paths, 'AUDIT_CHAIN_REPLICA', tmp_replica), \
                 patch.object(self_healing_responder, 'AUDIT_CHAIN', tmp_chain), \
                 patch.object(self_healing_responder, 'AUDIT_CHAIN_REPLICA', tmp_replica):


                from scripts.admin_mfa_recovery import generate_backup_codes, _audit_log_recovery_action

                raw_codes, hashed_codes = generate_backup_codes(4)
                save_users({"recoveryuser": {"role": "admin", "totp_secret": pyotp.random_base32(), "mfa_backup_codes": list(hashed_codes)}})

                # Log recovery action
                _audit_log_recovery_action("BACKUP_CODE_REDEEMED_USER_recoveryuser")

                # Verify audit chain block written
                self.assertTrue(os.path.exists(tmp_chain))
                self.assertTrue(os.path.exists(tmp_replica))
                with open(tmp_chain, "r") as f:
                    chain = json.load(f)

                actions = [b.get("action", "") for b in chain if isinstance(b, dict)]
                self.assertTrue(any("BACKUP_CODE_REDEEMED_USER_recoveryuser" in act for act in actions))


    def test_emergency_ip_unblock_writes_audit_chain(self):
        import tempfile
        import self_healing_responder
        import scripts.emergency_unblock_ip
        import _paths

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_chain = os.path.join(tmpdir, "audit_chain.json")
            tmp_replica = os.path.join(tmpdir, "audit_chain_replica.json")
            tmp_blocked = os.path.join(tmpdir, "blocked_ips.json")

            with patch.object(_paths, 'AUDIT_CHAIN', tmp_chain), \
                 patch.object(_paths, 'AUDIT_CHAIN_REPLICA', tmp_replica), \
                 patch.object(_paths, 'BLOCKED_IPS', tmp_blocked), \
                 patch.object(self_healing_responder, 'AUDIT_CHAIN', tmp_chain), \
                 patch.object(self_healing_responder, 'AUDIT_CHAIN_REPLICA', tmp_replica), \
                 patch.object(scripts.emergency_unblock_ip, 'AUDIT_CHAIN', tmp_chain), \
                 patch.object(scripts.emergency_unblock_ip, 'AUDIT_CHAIN_REPLICA', tmp_replica), \
                 patch.object(scripts.emergency_unblock_ip, 'BLOCKED_IPS', tmp_blocked):

                from scripts.emergency_unblock_ip import unblock_ips

                # Seed blocked IP list
                with open(tmp_blocked, "w") as f:
                    json.dump([{"ip": "192.168.1.100", "reason": "test"}], f)

                # Run emergency unblock
                success = unblock_ips(ip_address="192.168.1.100", operator="op_dr", reason="Emergency ER access", outage_log=True)
                self.assertTrue(success)

                # Assert IP unblocked (the file is JSON lines, one entry per line, like the responder writes it)
                with open(tmp_blocked, "r") as f:
                    blocked = [json.loads(l) for l in f if l.strip()]
                self.assertEqual(len(blocked), 0)

                # Assert audit chain block appended with operator, reason, and outage fields
                with open(tmp_chain, "r") as f:
                    chain = json.load(f)

                unblock_blocks = [b for b in chain if isinstance(b, dict) and "EMERGENCY_UNBLOCK_IP_192.168.1.100" in b.get("action", "")]
                self.assertGreater(len(unblock_blocks), 0)
                last_b = unblock_blocks[-1]
                self.assertEqual(last_b.get("operator"), "op_dr")
                self.assertEqual(last_b.get("actions_taken_during_outage"), "Emergency ER access")
                self.assertTrue(last_b.get("outage_post_incident"))



if __name__ == '__main__':
    unittest.main()




@unittest.skipUnless(HAS_PYOTP, "pyotp is not installed")
class TestBackupCodeRace(unittest.TestCase):
    def test_a_backup_code_cannot_be_redeemed_twice_even_with_a_stale_user_copy(self):
        import tempfile, importlib
        tmp = tempfile.TemporaryDirectory()
        import _paths
        g = save_users.__globals__
        saved = {k: g[k] for k in ("USERS_FILE", "USERS_HMAC_FILE", "TAMPER_ALERTS") if k in g}
        paths = {"USERS_FILE": os.path.join(tmp.name, "users.json"), "USERS_HMAC_FILE": os.path.join(tmp.name, ".h"),
                 "TAMPER_ALERTS": os.path.join(tmp.name, "t.log")}
        real_paths = {k: getattr(_paths, k) for k in ("USERS_FILE", "TAMPER_ALERTS")}
        try:
            g.update({k: v for k, v in paths.items() if k in g})
            for k in real_paths:
                setattr(_paths, k, paths[k])
            raw, hashed = _generate_backup_codes(2)
            save_users({"u": {"password": _hash_password("pw-long-enough-1"), "role": "user", "status": "approved",
                              "totp_secret": pyotp.random_base32(), "mfa_backup_codes": list(hashed)}})
            stale = dict(load_users()["u"])                       # what a parallel request loaded before the lock
            self.assertTrue(_dashboard._verify_mfa_code("u", raw[0], dict(stale)))
            self.assertFalse(_dashboard._verify_mfa_code("u", raw[0], dict(stale)))   # same stale copy: refused
        finally:
            g.update(saved)
            for k, v in real_paths.items():
                setattr(_paths, k, v)
            tmp.cleanup()

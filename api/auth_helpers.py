"""
auth_helpers.py: password hashing, TOTP and backup codes, first-run setup token. Pure helpers split out of
dashboard.py (which re-exports them); none of them reads dashboard state. The data directory is a parameter.
"""
import hashlib
import hmac as _hmac
import os
import secrets
from datetime import datetime, timezone

try:
    import pyotp
    _HAS_PYOTP = True
except ImportError:
    pyotp = None
    _HAS_PYOTP = False

# ---------------------------------------------------------------------------
# Password hashing — PBKDF2-HMAC-SHA256 (OWASP 2023: 260 000 iterations)
#
# Stored format:  pbkdf2:sha256:<iterations>:<salt_hex>:<key_hex>
# A stored value without the "pbkdf2:" prefix (an old plaintext password) never matches; init_db() hashes
# such values once at start-up so existing users are not locked out.
# ---------------------------------------------------------------------------

_PBKDF2_ITERS = 260_000
_PBKDF2_ALGO  = 'sha256'


def _hash_password(password: str) -> str:
    """Return a PBKDF2-HMAC-SHA256 hash string for `password`."""
    salt = secrets.token_bytes(16)
    key  = hashlib.pbkdf2_hmac(_PBKDF2_ALGO, password.encode('utf-8'), salt, _PBKDF2_ITERS)
    return f"pbkdf2:{_PBKDF2_ALGO}:{_PBKDF2_ITERS}:{salt.hex()}:{key.hex()}"


def _check_password(password: str, stored: str) -> bool:
    """Verify `password` against a PBKDF2 hash. A stored value that is not a hash (an old plaintext
    password) never matches: init_db() hashes such values once at start-up."""
    if not stored or not stored.startswith('pbkdf2:'):
        return False
    try:
        _prefix, algo, iters_str, salt_hex, key_hex = stored.split(':', 4)
        salt        = bytes.fromhex(salt_hex)
        expected    = bytes.fromhex(key_hex)
        iters       = int(iters_str)
        candidate   = hashlib.pbkdf2_hmac(algo, password.encode('utf-8'), salt, iters)
        return _hmac.compare_digest(expected, candidate)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# TOTP & Backup Code MFA Helpers
# ---------------------------------------------------------------------------

def _generate_totp_secret() -> str:
    if _HAS_PYOTP:
        return pyotp.random_base32()
    return secrets.token_hex(16)


def _hash_backup_code(code: str) -> str:
    return hashlib.sha256(code.encode('utf-8')).hexdigest()


def _generate_backup_codes(count: int = 8) -> tuple[list[str], list[str]]:
    raw_codes = [f"{secrets.randbelow(100000000):08d}" for _ in range(count)]
    hashed_codes = [_hash_backup_code(c) for c in raw_codes]
    return raw_codes, hashed_codes


DEFAULT_ADMIN_PASSWORD = "adminpass123"


def _qr_svg(text: str) -> str:
    try:
        import segno
        return segno.make(text, error="m").svg_inline(scale=5, dark="#111827", light=None)
    except Exception:
        return ""


def _enrol_mfa(username: str, user: dict) -> dict:
    """Generate a fresh TOTP secret and backup codes for the user record (caller saves)."""
    secret = _generate_totp_secret()
    raw_codes, hashed = _generate_backup_codes(8)
    user["totp_secret"] = secret
    user["mfa_backup_codes"] = hashed
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="SentiHealth") if _HAS_PYOTP else ""
    return {"otpauth_uri": uri, "qr_svg": _qr_svg(uri) if uri else "", "backup_codes": raw_codes, "totp_secret": secret}


def setup_token_path(data_dir: str) -> str:
    return os.path.join(data_dir, ".setup_token")


def issue_setup_token(data_dir: str) -> str:
    """The one-time code that lets whoever can read the server console finish first-run setup.
    Without it, anyone who can reach the server before the admin does could set the admin password."""
    path = setup_token_path(data_dir)
    try:
        with open(path) as f:
            existing = f.read().strip()
        if existing:
            return existing
    except OSError:
        pass
    token = secrets.token_urlsafe(12)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token)
    return token


def setup_token_ok(data_dir: str, candidate: str) -> bool:
    try:
        with open(setup_token_path(data_dir)) as f:
            expected = f.read().strip()
    except OSError:
        return False
    return bool(expected) and _hmac.compare_digest(expected.encode(), candidate.strip().encode())


def _needs_setup(users: dict) -> bool:
    admin = users.get("admin")
    if not admin:
        return True
    if admin.get("setup_complete"):
        return False
    return _check_password(DEFAULT_ADMIN_PASSWORD, admin.get("password", ""))

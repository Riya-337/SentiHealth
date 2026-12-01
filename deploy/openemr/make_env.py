"""Write deploy/openemr/.env with fresh random test passwords (git-ignored; never reuse real ones)."""
import os
import secrets

path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
if os.path.exists(path):
    raise SystemExit(f"{path} exists; delete it to regenerate")
with open(path, "w") as f:
    for k in ("OE_DB_ROOT_PASS", "OE_DB_PASS", "OE_ADMIN_PASS"):
        f.write(f"{k}={secrets.token_urlsafe(18)}\n")
os.chmod(path, 0o600)
print(f"wrote {path}")

"""
model_integrity.py: refuse to unpickle a model file that was not produced by this installation.

A pickle can run any code when it is loaded, so a replaced models/*.pkl would run on the sentinel host.
ml/train.py writes models/model_manifest.json (the SHA-256 of every model file) and signs it with an HMAC
key that stays on this host (SENTIHEALTH_MODEL_KEY, or config/.model_key, created on first use, mode 0600,
git-ignored). `verified_pickle_load` checks the signature and the file's hash on the same bytes it then
unpickles, so the file cannot be swapped between the check and the load.

Unsigned models are refused unless SENTIHEALTH_ALLOW_UNSIGNED_MODELS=1 (development only).
To trust the models already on this host:   python ml/model_integrity.py seal
To trust a data cache already on this host:  python ml/model_integrity.py sign-cache <file>
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import pickle
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS_DIR = os.path.join(_ROOT, "models")
KEY_FILE = os.path.join(_ROOT, "config", ".model_key")
MANIFEST = "model_manifest.json"
SIGNATURE = "model_manifest.sig"


class ModelIntegrityError(Exception):
    """A model file is unsigned, changed since it was signed, or the manifest signature is wrong."""


def _key() -> bytes:
    env = os.environ.get("SENTIHEALTH_MODEL_KEY", "").strip()
    if env:
        return bytes.fromhex(env)
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            return f.read()
    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    key = os.urandom(32)
    fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def _sign(manifest_bytes: bytes) -> str:
    return hmac.new(_key(), manifest_bytes, hashlib.sha256).hexdigest()


def seal(models_dir: str = MODELS_DIR) -> dict:
    """Write the manifest (hash of every *.pkl) and its signature. Trusts the files as they are now."""
    files = {}
    for name in sorted(os.listdir(models_dir)):
        if name.endswith(".pkl"):
            with open(os.path.join(models_dir, name), "rb") as f:
                files[name[:-4]] = hashlib.sha256(f.read()).hexdigest()
    data = json.dumps(files, indent=2).encode()
    with open(os.path.join(models_dir, MANIFEST), "wb") as f:
        f.write(data)
    with open(os.path.join(models_dir, SIGNATURE), "w") as f:
        f.write(_sign(data))
    return files


def _unsigned_allowed() -> bool:
    return os.environ.get("SENTIHEALTH_ALLOW_UNSIGNED_MODELS", "0") == "1"


def verified_pickle_load(path: str):
    """Unpickle `path` only if it matches the signed manifest next to it."""
    models_dir = os.path.dirname(os.path.abspath(path))
    stem = os.path.basename(path)[:-4] if path.endswith(".pkl") else os.path.basename(path)
    with open(path, "rb") as f:
        raw = f.read()
    if not _unsigned_allowed():
        try:
            with open(os.path.join(models_dir, MANIFEST), "rb") as f:
                manifest_bytes = f.read()
            with open(os.path.join(models_dir, SIGNATURE)) as f:
                signature = f.read().strip()
        except OSError as exc:
            raise ModelIntegrityError(f"no signed manifest for {os.path.basename(path)} (run: python ml/model_integrity.py seal)") from exc
        if not hmac.compare_digest(signature, _sign(manifest_bytes)):
            raise ModelIntegrityError("model manifest signature does not match: the manifest was changed")
        expected = json.loads(manifest_bytes).get(stem)
        if expected is None:
            raise ModelIntegrityError(f"{os.path.basename(path)} is not in the signed manifest")
        if not hmac.compare_digest(expected, hashlib.sha256(raw).hexdigest()):
            raise ModelIntegrityError(f"{os.path.basename(path)} changed since it was signed")
    return pickle.loads(raw)  # noqa: S301 (the bytes were verified above)


# --------------------------------------------------------------------------- signed caches
def write_signed_pickle(obj, path: str) -> None:
    """Pickle `obj` to `path` and write path + '.sig' (an HMAC of the bytes) beside it."""
    raw = pickle.dumps(obj, protocol=pickle.HIGHEST_PROTOCOL)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(raw)
    os.replace(tmp, path)
    with open(path + ".sig", "w") as f:
        f.write(_sign(raw))


def sign_existing_pickle(path: str) -> None:
    """Trust a cache file already on this host (one time): write its signature without changing the file."""
    with open(path, "rb") as f:
        raw = f.read()
    with open(path + ".sig", "w") as f:
        f.write(_sign(raw))


def read_signed_pickle(path: str):
    """The cached object, or None when the cache is missing, unsigned or changed since it was written.
    A cache can always be rebuilt, so a bad one is a miss, never something to unpickle."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
        with open(path + ".sig") as f:
            signature = f.read().strip()
    except OSError:
        return None
    if not hmac.compare_digest(signature, _sign(raw)):
        return None
    return pickle.loads(raw)  # noqa: S301 (signed by this host's key)


if __name__ == "__main__":
    if sys.argv[1:] == ["seal"]:
        for name, digest in seal().items():
            print(f"sealed {name}.pkl  {digest[:16]}…")
    elif len(sys.argv) == 3 and sys.argv[1] == "sign-cache":
        sign_existing_pickle(sys.argv[2])
        print(f"signed {sys.argv[2]}")
    else:
        print(__doc__)

"""Password checks (PBKDF2-SHA256) and signed session tokens (HMAC-SHA256), shared by the gate and the fake pages."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time

ITERATIONS = 200_000


def hash_password(password: str, salt: bytes = None, iterations: int = ITERATIONS) -> dict:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return {"salt": salt.hex(), "hash": digest.hex(), "iter": iterations}


def check_password(users: dict, user, password) -> bool:
    """Constant work whether or not the user exists, so a miss does not answer faster."""
    if not isinstance(user, str) or not isinstance(password, str) or len(password) > 256 or len(user) > 64:
        return False
    rec = users.get(user) or {"salt": "00" * 16, "hash": "00" * 32, "iter": ITERATIONS}
    try:
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(rec["salt"]), int(rec["iter"]))
    except (ValueError, KeyError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), rec["hash"]) and user in users


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_token(secret: bytes, user: str, scope: str, ttl: int = 8 * 3600, clock=time.time) -> str:
    body = _b64(json.dumps({"u": user, "s": scope, "exp": int(clock()) + ttl}, separators=(",", ":")).encode())
    sig = _b64(hmac.new(secret, body.encode(), hashlib.sha256).digest())
    return body + "." + sig


def check_token(secret: bytes, token, scope: str, clock=time.time):
    """The user name for a valid, unexpired token of this scope; None otherwise."""
    if not isinstance(token, str) or token.count(".") != 1 or len(token) > 512:
        return None
    body, sig = token.split(".")
    want = _b64(hmac.new(secret, body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(want, sig):
        return None
    try:
        data = json.loads(_unb64(body))
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict) or data.get("s") != scope or not isinstance(data.get("u"), str):
        return None
    if not isinstance(data.get("exp"), int) or data["exp"] <= clock():
        return None
    return data["u"]

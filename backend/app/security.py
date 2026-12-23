"""Authentication helpers. Secrets are read only from environment variables."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any

PBKDF2_ITERATIONS = 310_000


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def account_id(login: str) -> str:
    normalized = login.strip().lower().encode("utf-8")
    return "u" + hashlib.sha256(normalized).hexdigest()[:24]


def hash_password(password: str) -> tuple[str, str, int]:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, 32)
    return base64.b64encode(salt).decode(), base64.b64encode(digest).decode(), PBKDF2_ITERATIONS


def verify_password(password: str, salt: str, expected: str, iterations: int) -> bool:
    try:
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), base64.b64decode(salt), iterations, 32)
        return hmac.compare_digest(base64.b64encode(digest).decode(), expected)
    except (ValueError, TypeError):
        return False


def jwt_secret() -> bytes:
    value = os.getenv("JWT_SECRET", "")
    if len(value) < 32:
        raise RuntimeError("JWT_SECRET must be configured with at least 32 characters")
    return value.encode("utf-8")


def issue_token(subject: str, role: str, lifetime: int = 15 * 60, family_id: str | None = None) -> str:
    now = int(time.time())
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = {"sub": subject, "role": role, "iat": now, "exp": now + lifetime, "jti": secrets.token_urlsafe(18)}
    if family_id:
        claims["fid"] = family_id
    payload = _b64(json.dumps(claims, separators=(",", ":")).encode())
    unsigned = f"{header}.{payload}"
    signature = _b64(hmac.new(jwt_secret(), unsigned.encode(), hashlib.sha256).digest())
    return f"{unsigned}.{signature}"


def read_token(token: str) -> dict[str, Any]:
    try:
        header, payload, signature = token.split(".")
        unsigned = f"{header}.{payload}"
        expected = _b64(hmac.new(jwt_secret(), unsigned.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            raise ValueError("signature")
        data = json.loads(_unb64(payload))
        if int(data.get("exp", 0)) <= int(time.time()):
            raise ValueError("expired")
        return data
    except Exception as exc:
        raise ValueError("invalid token") from exc


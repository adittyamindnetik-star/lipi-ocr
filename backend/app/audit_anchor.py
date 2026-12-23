"""Signed audit-head anchors for off-host retention and verification."""
from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def _decode_key(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _canonical(value: dict[str, Any]) -> bytes:
    body = {key: value[key] for key in ("format", "sequence_no", "last_hash", "created_at")}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_anchor(sequence_no: int, last_hash: str, created_at: int, private_key_b64: str) -> dict[str, Any]:
    key = Ed25519PrivateKey.from_private_bytes(_decode_key(private_key_b64))
    body: dict[str, Any] = {"format": "lipi-audit-anchor-v1", "sequence_no": int(sequence_no), "last_hash": str(last_hash), "created_at": int(created_at)}
    body["signature"] = base64.urlsafe_b64encode(key.sign(_canonical(body))).decode("ascii").rstrip("=")
    return body


def verify_anchor(anchor: dict[str, Any], public_key_b64: str) -> bool:
    try:
        if anchor.get("format") != "lipi-audit-anchor-v1" or int(anchor["sequence_no"]) < 0:
            return False
        if len(str(anchor["last_hash"])) != 64 or int(anchor["created_at"]) < 0:
            return False
        key = Ed25519PublicKey.from_public_bytes(_decode_key(public_key_b64))
        signature = base64.urlsafe_b64decode(str(anchor["signature"]) + "=" * (-len(str(anchor["signature"])) % 4))
        key.verify(signature, _canonical(anchor))
        return True
    except Exception:
        return False

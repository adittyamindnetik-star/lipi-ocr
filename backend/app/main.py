"""Mind DMS API: authenticated DMS, OCR/ICR, Digital KYC Engine and evidence APIs."""
from __future__ import annotations

import base64
import asyncio
import hashlib
import hmac
import io
import json
import logging
import os
import secrets
import time
import uuid
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from decimal import Decimal
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from fastapi import Depends, FastAPI, File, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import Column, Integer, MetaData, String, Table, Text, create_engine, inspect, text
from sqlalchemy.engine import Connection, Engine
from PIL import Image, ImageFilter, ImageStat

from .recognition import Recognizer, ai_configured, ai_model_name, default_recognizer, image_bytes, validate_fields
from .security import account_id, hash_password, issue_token, read_token, verify_password
from .storage import BlobStore
from .providers import MockDocumentVerifier, MockFaceVerifier, MockIntegrationProvider, MockPADProvider
from .fraud import DEFAULT_FRAUD_RULES, MockFraudSignalProvider, evaluate_fraud, validate_rules

logger = logging.getLogger("lipi.api")
logger.setLevel(logging.INFO)

PERMISSIONS = [
    "dash.view", "emp.view", "emp.edit", "emp.import", "emp.approve", "emp.delete",
    "docs.view", "docs.upload", "docs.download", "docs.delete", "dig.view", "dig.edit",
    "dig.all", "dig.share", "dig.delete", "adm.analytics", "adm.audit", "adm.users", "adm.settings",
    "bio.verify", "wallet.view", "wallet.manage", "kyc.create", "kyc.review", "kyc.report",
    "fraud.check", "fraud.view", "fraud.review", "fraud.rules",
]
CLIENT_AUDIT_EVENTS = {
    "client.checkout", "client.delete", "client.emp_approve", "client.emp_create", "client.emp_delete",
    "client.emp_filedel", "client.emp_import", "client.emp_return", "client.emp_submit", "client.emp_upload",
    "client.export", "client.field_correction", "client.folder", "client.restore", "client.view", "client.zip",
}
ALL = set(PERMISSIONS)
DEFAULT_ROLES: dict[str, dict[str, Any]] = {
    "superadmin": {"name": "Super Admin", "perms": sorted(ALL)},
    "admin": {"name": "Admin", "perms": sorted(p for p in ALL if not p.endswith(".delete") and p not in {"adm.users", "adm.settings"})},
    "hr": {"name": "HR", "perms": ["dash.view", "emp.view", "emp.edit", "emp.import", "emp.approve", "docs.view", "docs.upload", "docs.download", "dig.view", "dig.edit", "bio.verify", "wallet.view", "kyc.create", "fraud.check"]},
    "member": {"name": "Records staff", "perms": ["dig.view", "dig.edit", "dig.share", "bio.verify", "wallet.view", "wallet.manage", "kyc.create", "fraud.check"]},
    "viewer": {"name": "Viewer", "perms": ["dash.view", "emp.view", "docs.view", "docs.download", "dig.view", "wallet.view", "kyc.report"]},
}

TEMPLATES = [
    {"id": "account_opening", "name": "Account opening", "fields": [
        {"key": "name", "label": "Applicant name", "type": "name"}, {"key": "nid", "label": "NID", "type": "nid"},
        {"key": "mobile", "label": "Mobile", "type": "mobile"}, {"key": "date", "label": "Date", "type": "date"},
        {"key": "account_no", "label": "Account number", "type": "account"}, {"key": "signature_present", "label": "Signature present", "type": "checkbox"}]},
    {"id": "loan_application", "name": "Loan application", "fields": [
        {"key": "name", "label": "Applicant name", "type": "name"}, {"key": "nid", "label": "NID", "type": "nid"},
        {"key": "mobile", "label": "Mobile", "type": "mobile"}, {"key": "amount_figures", "label": "Requested amount (figures)", "type": "amount_figures"},
        {"key": "amount_words", "label": "Requested amount (words)", "type": "amount_words"}, {"key": "date", "label": "Date", "type": "date"}]},
    {"id": "deposit_slip", "name": "Deposit slip", "fields": [
        {"key": "account_no", "label": "Account number", "type": "account"}, {"key": "name", "label": "Depositor name", "type": "name"},
        {"key": "amount_figures", "label": "Amount (figures)", "type": "amount_figures"}, {"key": "amount_words", "label": "Amount (words)", "type": "amount_words"},
        {"key": "date", "label": "Date", "type": "date"}]},
    {"id": "withdrawal_slip", "name": "Withdrawal slip", "fields": [
        {"key": "account_no", "label": "Account number", "type": "account"}, {"key": "name", "label": "Account holder", "type": "name"},
        {"key": "amount_figures", "label": "Amount (figures)", "type": "amount_figures"}, {"key": "amount_words", "label": "Amount (words)", "type": "amount_words"},
        {"key": "date", "label": "Date", "type": "date"}, {"key": "signature_present", "label": "Signature present", "type": "checkbox"}]},
    {"id": "cheque", "name": "Cheque", "fields": [
        {"key": "payee", "label": "Payee", "type": "name"}, {"key": "date", "label": "Date", "type": "date"},
        {"key": "amount_figures", "label": "Amount (figures)", "type": "amount_figures"}, {"key": "amount_words", "label": "Amount (words)", "type": "amount_words"},
        {"key": "account_no", "label": "Account number", "type": "account"}, {"key": "cheque_serial", "label": "Cheque serial", "type": "text"}, {"key": "signature_present", "label": "Signature present", "type": "checkbox"}]},
    {"id": "kyc_identity_document", "name": "Identity document extraction", "fields": [
        {"key": "name_bn", "label": "Name (Bangla)", "type": "name"}, {"key": "name_en", "label": "Name (English)", "type": "name"},
        {"key": "nid", "label": "NID number", "type": "nid"}, {"key": "dob", "label": "Date of birth", "type": "date"},
        {"key": "address", "label": "Address", "type": "text"}, {"key": "expiry", "label": "Expiry date", "type": "date"}]},
]

md = MetaData()
accounts = Table("accounts", md, Column("id", String, primary_key=True), Column("username", String, unique=True, nullable=False), Column("email", String, unique=True, nullable=False), Column("name", String, nullable=False), Column("role", String, nullable=False), Column("salt", String, nullable=False), Column("pw_hash", String, nullable=False), Column("iterations", Integer, nullable=False), Column("disabled", Integer, default=0), Column("must_change", Integer, default=0), Column("builtin", Integer, default=0), Column("created_at", Integer, nullable=False), Column("payload", Text, default="{}"))
employees = Table("employees", md, Column("id", String, primary_key=True), Column("payload", Text, nullable=False), Column("updated_at", Integer, nullable=False))
employee_files = Table("employee_files", md, Column("id", String, primary_key=True), Column("emp_id", String, nullable=False), Column("metadata_json", Text, nullable=False), Column("storage_key", String, nullable=False))
documents = Table("documents", md, Column("id", String, primary_key=True), Column("owner_id", String, nullable=False), Column("payload", Text, nullable=False), Column("storage_key", String), Column("created_at", Integer))
settings = Table("settings", md, Column("key", String, primary_key=True), Column("value", Text, nullable=False))
user_settings = Table("user_settings", md, Column("user_id", String, primary_key=True), Column("key", String, primary_key=True), Column("value", Text, nullable=False))
templates = Table("templates", md, Column("id", String, primary_key=True), Column("payload", Text, nullable=False))
audit_log = Table("audit_log", md, Column("id", String, primary_key=True), Column("at", Integer, nullable=False), Column("actor_id", String), Column("actor_email", String), Column("actor_name", String), Column("event", String, nullable=False), Column("detail", Text, nullable=False), Column("sequence_no", Integer, unique=True), Column("prev_hash", String), Column("entry_hash", String))
audit_chain_state = Table("audit_chain_state", md, Column("id", String, primary_key=True), Column("sequence_no", Integer, nullable=False), Column("last_hash", String, nullable=False))
auth_rate_limits = Table("auth_rate_limits", md, Column("username_hash", String, primary_key=True), Column("attempts_json", Text, nullable=False), Column("updated_at", Integer, nullable=False))
refresh_tokens = Table("refresh_tokens", md, Column("id", String, primary_key=True), Column("token_hash", String, nullable=False, unique=True), Column("user_id", String, nullable=False), Column("created_at", Integer, nullable=False), Column("expires_at", Integer, nullable=False), Column("revoked_at", Integer), Column("rotated_to", String), Column("family_id", String))
auth_token_families = Table("auth_token_families", md, Column("id", String, primary_key=True), Column("user_id", String, nullable=False), Column("created_at", Integer, nullable=False), Column("expires_at", Integer, nullable=False), Column("revoked_at", Integer))
revoked_access_tokens = Table("revoked_access_tokens", md, Column("jti", String, primary_key=True), Column("expires_at", Integer, nullable=False), Column("revoked_at", Integer, nullable=False))
recognition_usage = Table("recognition_usage", md, Column("id", String, primary_key=True), Column("at", Integer, nullable=False), Column("user_id", String, nullable=False), Column("mode", String, nullable=False), Column("model", String), Column("input_tokens", Integer, nullable=False), Column("output_tokens", Integer, nullable=False), Column("estimated_cost_usd", String))
review_items = Table("review_items", md, Column("id", String, primary_key=True), Column("recognition_id", String, nullable=False), Column("user_id", String, nullable=False), Column("field_key", String, nullable=False), Column("label", String, nullable=False), Column("value", Text, nullable=False), Column("raw_text", Text, nullable=False), Column("confidence", String, nullable=False), Column("flags", Text, nullable=False), Column("zone", Text), Column("status", String, nullable=False), Column("corrected_value", Text), Column("reviewer_id", String), Column("created_at", Integer, nullable=False), Column("updated_at", Integer, nullable=False))
wallet_items = Table("wallet_items", md, Column("id", String, primary_key=True), Column("owner_id", String, nullable=False), Column("encrypted_payload", Text, nullable=False), Column("expires_at", Integer, nullable=False), Column("revoked_at", Integer), Column("created_at", Integer, nullable=False))
wallet_shares = Table("wallet_shares", md, Column("id", String, primary_key=True), Column("wallet_id", String, nullable=False), Column("token_hash", String, nullable=False), Column("pw_salt", String, nullable=False), Column("pw_hash", String, nullable=False), Column("iterations", Integer, nullable=False), Column("expires_at", Integer, nullable=False), Column("revoked_at", Integer), Column("created_at", Integer, nullable=False))
kyc_sessions = Table("kyc_sessions", md, Column("id", String, primary_key=True), Column("owner_id", String, nullable=False), Column("status", String, nullable=False), Column("tier", String, nullable=False), Column("consent_json", Text, nullable=False), Column("purpose", Text, nullable=False), Column("device_json", Text, nullable=False), Column("created_at", Integer, nullable=False), Column("expires_at", Integer, nullable=False), Column("version", Integer, nullable=False, default=1), Column("legal_hold", Integer, nullable=False, default=0))
kyc_steps = Table("kyc_steps", md, Column("id", String, primary_key=True), Column("session_id", String, nullable=False), Column("step", String, nullable=False), Column("status", String, nullable=False), Column("score", String), Column("evidence_json", Text, nullable=False), Column("reviewer_id", String), Column("created_at", Integer, nullable=False))
kyc_decisions = Table("kyc_decisions", md, Column("id", String, primary_key=True), Column("session_id", String, nullable=False), Column("maker_id", String, nullable=False), Column("checker_id", String), Column("decision", String, nullable=False), Column("reason", Text, nullable=False), Column("created_at", Integer, nullable=False))
kyc_challenges = Table("kyc_challenges", md, Column("id", String, primary_key=True), Column("session_id", String, nullable=False), Column("nonce_hash", String, nullable=False), Column("challenge", String, nullable=False), Column("expires_at", Integer, nullable=False), Column("used_at", Integer))
fraud_rules = Table("fraud_rules", md, Column("id", String, primary_key=True), Column("version", Integer, nullable=False), Column("rules_json", Text, nullable=False), Column("created_by", String), Column("created_at", Integer, nullable=False))
fraud_checks = Table("fraud_checks", md, Column("id", String, primary_key=True), Column("domain", String, nullable=False), Column("score", Integer, nullable=False), Column("decision", String, nullable=False), Column("severity", String, nullable=False), Column("reasons_json", Text, nullable=False), Column("evidence_json", Text, nullable=False), Column("signals_json", Text, nullable=False), Column("model_scores_json", Text, nullable=False), Column("link_hashes_json", Text, nullable=False), Column("user_id", String, nullable=False), Column("alert_id", String), Column("rule_version", Integer, nullable=False), Column("created_at", Integer, nullable=False))
fraud_alerts = Table("fraud_alerts", md, Column("id", String, primary_key=True), Column("check_id", String, nullable=False, unique=True), Column("domain", String, nullable=False), Column("alert_type", String, nullable=False), Column("severity", String, nullable=False), Column("score", Integer, nullable=False), Column("decision", String, nullable=False), Column("status", String, nullable=False), Column("reasons_json", Text, nullable=False), Column("evidence_json", Text, nullable=False), Column("link_hashes_json", Text, nullable=False), Column("created_by", String, nullable=False), Column("assigned_to", String), Column("disposition", String), Column("feedback_label", String), Column("disposition_by", String), Column("created_at", Integer, nullable=False), Column("updated_at", Integer, nullable=False), Column("sla_due", Integer, nullable=False))
fraud_events = Table("fraud_events", md, Column("id", String, primary_key=True), Column("alert_id", String, nullable=False), Column("actor_id", String), Column("event", String, nullable=False), Column("detail_json", Text, nullable=False), Column("at", Integer, nullable=False))

DEFAULT_CONFIG = {"engine": "tess", "lang": "ben+eng", "thr": 70, "maxFiles": 30, "allowAI": True, "reqDocs": ["NID copy", "Photo", "Educational certificate", "Police verification"], "roles": DEFAULT_ROLES, "idle": 30, "banner": "", "fraud": {"bulk_access_threshold": 10, "bulk_access_window_seconds": 300, "bulk_access_cooldown_seconds": 900, "link_window_seconds": 86400, "device_velocity_threshold": 5, "phone_velocity_threshold": 5, "branch_exempt_device_ids": [], "agent_check_threshold": 25, "branch_check_threshold": 100, "business_start_hour": 8, "business_end_hour": 18}, "kyc": {"session_minutes": 30, "raw_image_retention_days": 90, "min_age": 18, "tier_limits": {"simplified": {"attempts": 3, "transaction_ceiling": None}, "regular": {"attempts": 5, "transaction_ceiling": None}}, "face_match_threshold": 80, "face_manual_margin": 8, "pad_threshold": 70, "quality_min_score": 60}}


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=1, max_length=1024)


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=256)


class AccountIn(BaseModel):
    username: str = Field(min_length=3, max_length=200)
    name: str = Field(min_length=1, max_length=120)
    role: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=8, max_length=1024)
    branch_id: str | None = Field(default=None, max_length=80)


class SettingsIn(BaseModel):
    settings: dict[str, Any]


class RecognitionIn(BaseModel):
    image: str = Field(min_length=64)
    mode: str
    lang: str
    template_id: str | None = None


class CorrectionIn(BaseModel):
    corrected_value: str = Field(max_length=15000)


class WalletIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    nid_ref_masked: str = Field(min_length=1, max_length=40)
    verification_level: str = Field(min_length=1, max_length=40)
    expires_at: int
    issuer: str = Field(min_length=1, max_length=120)
    purpose: str = Field(min_length=5, max_length=500)
    consent: bool
    photo_ref: str | None = None


class KycStartIn(BaseModel):
    purpose: str = Field(min_length=5, max_length=500)
    language: str = "ben+eng"
    tier: str = "regular"
    consent: bool
    declared_address: str | None = Field(default=None, max_length=500)
    device: dict[str, Any] = Field(default_factory=dict)


class FraudCheckIn(BaseModel):
    domain: str = Field(min_length=3, max_length=40)
    signals: dict[str, bool | int | float] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list, max_length=100)
    link_values: dict[str, str] = Field(default_factory=dict)
    model_scores: dict[str, float] = Field(default_factory=dict)
    case_type: str | None = Field(default=None, max_length=80)


class FraudRulesIn(BaseModel):
    rules: dict[str, Any]


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _loads(value: str | None, fallback: Any = None) -> Any:
    try:
        return json.loads(value) if value else fallback
    except (TypeError, json.JSONDecodeError):
        return fallback


def _save_login_attempts(conn: Connection, username_hash: str, attempts: list[int] | dict[str, Any], now: int) -> None:
    exists = conn.execute(text("SELECT 1 FROM auth_rate_limits WHERE username_hash=:hash"), {"hash": username_hash}).first()
    if exists:
        conn.execute(auth_rate_limits.update().where(auth_rate_limits.c.username_hash == username_hash).values(attempts_json=_json(attempts), updated_at=now))
    else:
        conn.execute(auth_rate_limits.insert().values(username_hash=username_hash, attempts_json=_json(attempts), updated_at=now))


def _row(row: Any) -> dict[str, Any] | None:
    return dict(row._mapping) if row is not None else None


def _now() -> int:
    return int(time.time())


def _public_account(row: dict[str, Any]) -> dict[str, Any]:
    return {"id": row["id"], "username": row["username"], "email": row["email"], "name": row["name"], "role": row["role"],
            "disabled": bool(row["disabled"]), "mustChange": bool(row["must_change"]), "builtin": bool(row["builtin"]),
            "created": row["created_at"], **(_loads(row.get("payload"), {}) or {})}


def _config(conn: Connection) -> dict[str, Any]:
    row = conn.execute(text("SELECT value FROM settings WHERE key='app'")).first()
    return {**DEFAULT_CONFIG, **(_loads(row[0], {}) if row else {})}


def _migrate_role_permissions(conn: Connection) -> None:
    row = conn.execute(text("SELECT value FROM settings WHERE key='app'")).first()
    if not row:
        return
    config = _loads(row[0], {})
    roles = config.get("roles")
    if not isinstance(roles, dict):
        return
    changed = False
    for role_id, default in DEFAULT_ROLES.items():
        current = roles.get(role_id)
        if not isinstance(current, dict):
            continue
        perms = current.get("perms")
        if not isinstance(perms, list):
            continue
        new_perms = list(perms)
        for permission in default["perms"]:
            if permission.startswith("fraud.") and permission not in new_perms:
                new_perms.append(permission)
                changed = True
        if new_perms != perms:
            current["perms"] = new_perms
    if changed:
        config["roles"] = roles
        conn.execute(settings.update().where(settings.c.key == "app").values(value=_json(config)))


def _append_audit(conn: Connection, actor: dict[str, Any] | None, event: str, detail: str = "") -> None:
    if conn.dialect.name == "sqlite":
        conn.execute(text("UPDATE audit_chain_state SET sequence_no=sequence_no WHERE id='main'"))
    else:
        conn.execute(text("SELECT sequence_no FROM audit_chain_state WHERE id='main' FOR UPDATE")).first()
    state = conn.execute(text("SELECT sequence_no,last_hash FROM audit_chain_state WHERE id='main'")).first()
    sequence_no = (int(state._mapping["sequence_no"]) if state else 0) + 1
    previous = str(state._mapping["last_hash"]) if state else "0" * 64
    item = {"id": str(uuid.uuid4()), "at": _now(), "actor_id": (actor or {}).get("id"),
            "actor_email": (actor or {}).get("email"), "actor_name": (actor or {}).get("name"),
            "event": event[:80], "detail": str(detail)[:1000], "sequence_no": sequence_no, "prev_hash": previous}
    item["entry_hash"] = hashlib.sha256(_json(item).encode("utf-8")).hexdigest()
    conn.execute(audit_log.insert().values(**item))
    if state:
        conn.execute(audit_chain_state.update().where(audit_chain_state.c.id == "main").values(sequence_no=sequence_no, last_hash=item["entry_hash"]))
    else:
        conn.execute(audit_chain_state.insert().values(id="main", sequence_no=sequence_no, last_hash=item["entry_hash"]))


def _verify_audit_chain(conn: Connection) -> dict[str, Any]:
    rows = conn.execute(text("SELECT * FROM audit_log ORDER BY sequence_no,id")).all()
    previous = "0" * 64
    expected_sequence = 1
    for row in rows:
        item = dict(row._mapping)
        canonical = {key: item[key] for key in ("id", "at", "actor_id", "actor_email", "actor_name", "event", "detail", "sequence_no", "prev_hash")}
        digest = hashlib.sha256(_json(canonical).encode("utf-8")).hexdigest()
        if item.get("sequence_no") != expected_sequence or item.get("prev_hash") != previous or not hmac.compare_digest(str(item.get("entry_hash") or ""), digest):
            return {"valid": False, "checked_entries": expected_sequence - 1, "first_invalid_id": item["id"], "last_hash": previous}
        previous = digest; expected_sequence += 1
    state = conn.execute(text("SELECT sequence_no,last_hash FROM audit_chain_state WHERE id='main'")).first()
    if state and (int(state._mapping["sequence_no"]) != len(rows) or state._mapping["last_hash"] != previous):
        return {"valid": False, "checked_entries": len(rows), "first_invalid_id": None, "last_hash": previous, "state_mismatch": True}
    return {"valid": True, "checked_entries": len(rows), "first_invalid_id": None, "last_hash": previous}


def _validate_audit_bundle(rows: list[dict[str, Any]], state_rows: list[dict[str, Any]]) -> str:
    ordered = sorted(rows, key=lambda item: int(item.get("sequence_no") or 0))
    previous = "0" * 64
    for sequence, item in enumerate(ordered, 1):
        canonical = {key: item.get(key) for key in ("id", "at", "actor_id", "actor_email", "actor_name", "event", "detail", "sequence_no", "prev_hash")}
        digest = hashlib.sha256(_json(canonical).encode("utf-8")).hexdigest()
        if int(item.get("sequence_no") or 0) != sequence or item.get("prev_hash") != previous or not hmac.compare_digest(str(item.get("entry_hash") or ""), digest):
            raise HTTPException(422, "Backup audit history failed chain validation")
        previous = digest
    state = next((row for row in state_rows if row.get("id") == "main"), None)
    if state and (int(state.get("sequence_no") or 0) != len(ordered) or state.get("last_hash") != previous):
        raise HTTPException(422, "Backup audit head does not match its records")
    return previous


def _merge_backup_audit(conn: Connection, bundle: dict[str, Any]) -> int:
    if "audit_log" not in bundle or "audit_chain_state" not in bundle:
        return 0
    incoming = sorted(bundle["audit_log"], key=lambda item: int(item.get("sequence_no") or 0))
    incoming_tail = _validate_audit_bundle(incoming, bundle["audit_chain_state"])
    current = [dict(row._mapping) for row in conn.execute(text("SELECT * FROM audit_log ORDER BY sequence_no" )).all()]
    if current:
        current_state = _verify_audit_chain(conn)
        if not current_state["valid"]:
            raise HTTPException(409, "Current audit chain is invalid; backup restore cannot merge histories")
        overlap = min(len(current), len(incoming))
        if any(current[index]["entry_hash"] != incoming[index]["entry_hash"] for index in range(overlap)):
            raise HTTPException(409, "Backup and current audit histories do not share a common prefix")
    add = incoming[len(current):] if len(incoming) > len(current) else []
    for item in add:
        conn.execute(audit_log.insert().values(**item))
    tail_hash = incoming_tail if len(incoming) >= len(current) else (current[-1]["entry_hash"] if current else "0" * 64)
    tail_sequence = max(len(incoming), len(current))
    state = conn.execute(text("SELECT id FROM audit_chain_state WHERE id='main'")).first()
    if state:
        conn.execute(audit_chain_state.update().where(audit_chain_state.c.id == "main").values(sequence_no=tail_sequence, last_hash=tail_hash))
    else:
        conn.execute(audit_chain_state.insert().values(id="main", sequence_no=tail_sequence, last_hash=tail_hash))
    return len(add)


def _perm(conn: Connection, user: dict[str, Any], permission: str) -> bool:
    if user["role"] in {"superadmin", "owner"}:
        return True
    roles = _config(conn).get("roles") or DEFAULT_ROLES
    role = roles.get(user["role"])
    if isinstance(role, dict) and isinstance(role.get("perms"), list):
        return permission in role["perms"]
    return permission in DEFAULT_ROLES.get(user["role"], {}).get("perms", [])


def _require(conn: Connection, user: dict[str, Any], permission: str) -> None:
    if not _perm(conn, user, permission):
        raise HTTPException(403, "Permission denied")


def _encrypt_data(plaintext: bytes, purpose: bytes) -> bytes:
    encoded = os.getenv("DATA_ENCRYPTION_KEY", "")
    try:
        key = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except Exception as exc:
        raise RuntimeError("DATA_ENCRYPTION_KEY is not configured") from exc
    if len(key) != 32:
        raise RuntimeError("DATA_ENCRYPTION_KEY must decode to 32 bytes")
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, purpose)


def _decrypt_data(ciphertext: bytes, purpose: bytes) -> bytes:
    encoded = os.getenv("DATA_ENCRYPTION_KEY", "")
    key = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    if len(key) != 32 or len(ciphertext) < 29:
        raise ValueError("encrypted data unavailable")
    return AESGCM(key).decrypt(ciphertext[:12], ciphertext[12:], purpose)


def _ip_signal(remote_ip: str) -> str:
    encoded = os.getenv("DATA_ENCRYPTION_KEY", "")
    try: key = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except Exception as exc: raise RuntimeError("DATA_ENCRYPTION_KEY is not configured") from exc
    if len(key) != 32: raise RuntimeError("DATA_ENCRYPTION_KEY must decode to 32 bytes")
    return hmac.new(key, remote_ip.encode(), hashlib.sha256).hexdigest()[:24]


def _seal_json(value: Any, purpose: bytes) -> str:
    return base64.b64encode(_encrypt_data(_json(value).encode("utf-8"), purpose)).decode("ascii")


def _open_json(value: str, purpose: bytes) -> Any:
    return json.loads(_decrypt_data(base64.b64decode(value), purpose))


def _active_fraud_rules(conn: Connection) -> tuple[int, dict[str, Any]]:
    row = conn.execute(text("SELECT version,rules_json FROM fraud_rules ORDER BY version DESC LIMIT 1")).first()
    if not row:
        return 1, DEFAULT_FRAUD_RULES
    return int(row._mapping["version"]), _loads(row._mapping["rules_json"], DEFAULT_FRAUD_RULES)


def _derive_operational_fraud_signals(conn: Connection, user: dict[str, Any], domain: str, signals: dict[str, Any], now: int | None = None) -> dict[str, Any]:
    result = dict(signals); now = now or _now(); config = _config(conn).get("fraud", {})
    if domain in {"document", "identity", "biometric", "cheque", "payment", "dms", "kyc", "icr"}:
        local = datetime.fromtimestamp(now, ZoneInfo(os.getenv("LIPI_BUSINESS_TIMEZONE", "Asia/Dhaka")))
        start = max(0, min(23, int(config.get("business_start_hour", 8))))
        end = max(start + 1, min(24, int(config.get("business_end_hour", 18))))
        result["after_hours_access"] = bool(result.get("after_hours_access")) or local.hour < start or local.hour >= end
    one_hour = now - 3600
    agent_id = str(user.get("agent_id") or user.get("id") or "")
    if agent_id:
        agent_checks = int(conn.execute(text("SELECT COUNT(*) FROM fraud_checks WHERE user_id=:id AND created_at>=:since"), {"id": user["id"], "since": one_hour}).scalar_one())
        if agent_checks >= int(config.get("agent_check_threshold", 25)):
            result["agent_anomaly"] = True
    branch_id = str(user.get("branch_id") or user.get("branchId") or "")
    if branch_id:
        branch_users = []
        for row in conn.execute(text("SELECT id,payload FROM accounts WHERE disabled=0")).all():
            payload = _loads(row._mapping["payload"], {}) or {}
            if str(payload.get("branch_id") or payload.get("branchId") or "") == branch_id:
                branch_users.append(row._mapping["id"])
        if branch_users:
            params = {f"u{i}": uid for i, uid in enumerate(branch_users)}
            params["since"] = one_hour
            keys = ",".join(f":u{i}" for i in range(len(branch_users)))
            branch_checks = int(conn.execute(text(f"SELECT COUNT(*) FROM fraud_checks WHERE user_id IN ({keys}) AND created_at>=:since"), params).scalar_one())
            if branch_checks >= int(config.get("branch_check_threshold", 100)):
                result["branch_anomaly"] = True
    return result


def _fraud_link_hashes(link_values: dict[str, str]) -> dict[str, str]:
    encoded = os.getenv("DATA_ENCRYPTION_KEY", "")
    key = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    if len(key) != 32:
        raise RuntimeError("DATA_ENCRYPTION_KEY must decode to 32 bytes")
    return {str(kind)[:40]: hmac.new(key, str(value).strip().casefold().encode(), hashlib.sha256).hexdigest()
            for kind, value in link_values.items() if str(value).strip()}


def _record_fraud_check(conn: Connection, user: dict[str, Any], domain: str, signals: dict[str, Any],
                        evidence_refs: list[str], model_scores: dict[str, float] | None = None,
                        link_values: dict[str, str] | None = None, case_type: str | None = None) -> dict[str, Any]:
    version, rules = _active_fraud_rules(conn)
    signals = _derive_operational_fraud_signals(conn, user, domain, signals)
    unknown = set(signals) - set(rules.get("signals", {}))
    if unknown:
        logger.warning("fraud_unknown_signals_ignored count=%s names=%s", len(unknown), ",".join(sorted(unknown)[:20]))
        signals = {key: value for key, value in signals.items() if key not in unknown}
    raw_links = dict(link_values or {})
    branch_exempt = str(raw_links.pop("branch_device_exempt", "false")).casefold() in {"true", "1", "yes"}
    hashes = _fraud_link_hashes(raw_links)
    if hashes:
        counts = {key: 0 for key in hashes}
        matching_cheque = False
        velocity_sessions: dict[str, set[str]] = {"device": set(), "phone": set()}
        config = _config(conn).get("fraud", {})
        window = max(300, min(365 * 86400, int(config.get("link_window_seconds", 86400))))
        for prior in conn.execute(text("SELECT id,domain,link_hashes_json FROM fraud_checks WHERE created_at>=:since ORDER BY created_at DESC LIMIT 5000"), {"since": _now() - window}).all():
            prior_hashes = _loads(prior._mapping["link_hashes_json"], {})
            same_session = bool(hashes.get("session") and prior_hashes.get("session") == hashes.get("session"))
            for key, digest in hashes.items():
                if not same_session and prior_hashes.get(key) == digest:
                    counts[key] += 1
                    if key in velocity_sessions:
                        velocity_sessions[key].add(prior_hashes.get("session") or prior._mapping["id"])
            if domain == "cheque" and prior._mapping["domain"] == "cheque" and all(k in hashes and prior_hashes.get(k) == hashes[k] for k in ("cheque_serial", "account", "amount")):
                matching_cheque = True
        if domain in {"document", "identity", "biometric", "kyc"}:
            for key, signal in (("nid", "duplicate_nid"), ("face", "duplicate_face")):
                if counts.get(key, 0): signals[signal] = True
            if not branch_exempt:
                if len(velocity_sessions["device"]) >= int(config.get("device_velocity_threshold", 5)): signals["duplicate_device"] = True; signals["device_velocity"] = True
                if len(velocity_sessions["phone"]) >= int(config.get("phone_velocity_threshold", 5)): signals["duplicate_phone"] = True; signals["phone_velocity"] = True
        if matching_cheque: signals["duplicate_cheque"] = True
    result = evaluate_fraud(domain, signals, evidence_refs, model_scores or {}, rules)
    check_id = str(uuid.uuid4()); alert_id = str(uuid.uuid4()) if result["decision"] != "pass" else None; now = _now()
    result.update({"check_id": check_id, "alert_id": alert_id, "rule_version": version})
    conn.execute(fraud_checks.insert().values(id=check_id, domain=domain, score=result["score"], decision=result["decision"], severity=result["severity"], reasons_json=_json(result["reasons"]), evidence_json=_json(result["evidence_refs"]), signals_json=_json(signals), model_scores_json=_json(result["model_scores"]), link_hashes_json=_json(hashes), user_id=user["id"], alert_id=alert_id, rule_version=version, created_at=now))
    if alert_id:
        matched = result["matched_signals"]
        alert_type = case_type or (matched[0] if matched else domain)
        sla_hours = 4 if result["severity"] == "critical" else 24 if result["severity"] == "high" else 72
        conn.execute(fraud_alerts.insert().values(id=alert_id, check_id=check_id, domain=domain, alert_type=alert_type, severity=result["severity"], score=result["score"], decision=result["decision"], status="open", reasons_json=_json(result["reasons"]), evidence_json=_json(result["evidence_refs"]), link_hashes_json=_json(hashes), created_by=user["id"], assigned_to=None, disposition=None, feedback_label=None, disposition_by=None, created_at=now, updated_at=now, sla_due=now + sla_hours * 3600))
        conn.execute(fraud_events.insert().values(id=str(uuid.uuid4()), alert_id=alert_id, actor_id=user["id"], event="created", detail_json=_json({"check_id": check_id, "domain": domain, "rule_version": version}), at=now))
    _append_audit(conn, user, "fraud_check", f"domain={domain}; decision={result['decision']}; score={result['score']}; check_id={check_id}; alert_id={alert_id or ''}")
    return result


def _fraud_alert_public(row: dict[str, Any]) -> dict[str, Any]:
    value = dict(row)
    return {**{k: v for k, v in value.items() if k not in {"reasons_json", "evidence_json", "link_hashes_json"}},
            "reasons": _loads(value.get("reasons_json"), []), "evidence_refs": _loads(value.get("evidence_json"), []),
            }


def _simple_pdf(lines: list[str]) -> bytes:
    clean = []
    for line in lines:
        text_value = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in str(line))
        while text_value:
            clean.append(text_value[:96]); text_value = text_value[96:]
    commands = ["BT", "/F1 9 Tf", "48 750 Td", "12 TL"]
    for line in clean[:55]:
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        commands.append(f"({escaped}) Tj T*")
    commands.append("ET")
    stream = "\n".join(commands).encode("ascii")
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
               b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"]
    output = bytearray(b"%PDF-1.4\n%MindDmsEvidence\n"); offsets = [0]
    for index, obj in enumerate(objects, 1):
        offsets.append(len(output)); output.extend(f"{index} 0 obj\n".encode()); output.extend(obj); output.extend(b"\nendobj\n")
    xref_offset = len(output); output.extend(f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]: output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode())
    return bytes(output)


EXPORT_AUDIT_EVENTS = ("employee_file_download", "employee_photo_view", "document_blob_view", "backup_export", "wallet_photo_view", "kyc_evidence_export", "fraud_evidence_export", "client.export", "client.zip")


def _check_bulk_export(conn: Connection, user: dict[str, Any], evidence_ref: str) -> dict[str, Any] | None:
    config = _config(conn).get("fraud", {})
    window = max(60, min(86400, int(config.get("bulk_access_window_seconds", 300))))
    threshold = max(2, min(10000, int(config.get("bulk_access_threshold", 10))))
    cooldown = max(0, min(86400, int(config.get("bulk_access_cooldown_seconds", 900))))
    placeholders = ",".join(f":e{i}" for i in range(len(EXPORT_AUDIT_EVENTS)))
    params = {"uid": user["id"], "since": _now() - window, **{f"e{i}": event for i, event in enumerate(EXPORT_AUDIT_EVENTS)}}
    count = int(conn.execute(text(f"SELECT COUNT(*) FROM audit_log WHERE actor_id=:uid AND at>=:since AND event IN ({placeholders})"), params).scalar_one())
    if count < threshold:
        return None
    if cooldown and conn.execute(text("SELECT 1 FROM fraud_alerts WHERE created_by=:uid AND alert_type='bulk_export_anomaly' AND created_at>=:since LIMIT 1"), {"uid": user["id"], "since": _now() - cooldown}).first():
        return None
    return _record_fraud_check(conn, user, "dms", {"bulk_export_anomaly": True}, [evidence_ref], {}, {}, "bulk_export_anomaly")


def _strict_recognition(mode: str, body: dict[str, Any], template: dict[str, Any] | None) -> dict[str, Any]:
    if mode == "ocr":
        if set(body) != {"text"} or not isinstance(body.get("text"), str):
            raise ValueError("OCR structured output did not match the required schema")
        return {"text": body["text"], "lines": [], "fields": []}
    if mode == "icr":
        if set(body) != {"text", "lines"} or not isinstance(body.get("text"), str) or not isinstance(body.get("lines"), list):
            raise ValueError("ICR structured output did not match the required schema")
        lines = []
        for line in body["lines"]:
            if set(line) != {"text", "confidence", "is_handwritten"} or not isinstance(line["text"], str) or not isinstance(line["confidence"], (int, float)) or not isinstance(line["is_handwritten"], bool):
                raise ValueError("ICR line did not match the required schema")
            lines.append({"text": line["text"], "confidence": max(0, min(100, float(line["confidence"]))), "is_handwritten": line["is_handwritten"]})
        return {"text": body["text"], "lines": lines, "fields": []}
    if mode == "form" and template:
        raw_fields = body.get("fields") if set(body) == {"fields"} else None
        expected = {f["key"] for f in template["fields"]}
        if not isinstance(raw_fields, list) or {f.get("key") for f in raw_fields if isinstance(f, dict)} != expected or len(raw_fields) != len(expected):
            raise ValueError("Form structured output did not match template fields")
        for field in raw_fields:
            if set(field) != {"key", "value", "confidence", "raw_text", "zone"} or not isinstance(field["value"], str) or not isinstance(field["raw_text"], str) or not isinstance(field["confidence"], (int, float)):
                raise ValueError("Form field did not match the required schema")
        values = validate_fields(raw_fields, template)
        text_value = "\n".join(f"{f['label']}: {f['value']}" for f in values)
        return {"text": text_value, "lines": [], "fields": values}
    raise ValueError("Recognition output did not match the requested mode")


def _seed_accounts(conn: Connection) -> None:
    raw = os.getenv("LIPI_BOOTSTRAP_USERS", "").strip()
    if not raw:
        return
    try:
        users = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("LIPI_BOOTSTRAP_USERS must be a JSON array") from exc
    if not isinstance(users, list):
        raise RuntimeError("LIPI_BOOTSTRAP_USERS must be a JSON array")
    passwords = [u.get("password") for u in users if isinstance(u, dict)]
    if len(passwords) != len(set(passwords)):
        raise RuntimeError("Each bootstrap account must have a distinct password")
    for item in users:
        if not isinstance(item, dict) or not all(item.get(k) for k in ("username", "name", "role", "password")):
            raise RuntimeError("Each bootstrap account needs username, name, role and password")
        username = str(item["username"]).strip().lower()
        role = str(item["role"])
        # Preview/bootstrap deployments use the reserved owner role; it has the
        # same server-side access as superadmin but is not assignable through
        # the account-management API.
        if role not in DEFAULT_ROLES and role != "owner":
            raise RuntimeError("Bootstrap account uses an unknown role")
        uid = str(item.get("id") or account_id(username))
        if conn.execute(text("SELECT id FROM accounts WHERE id=:id"), {"id": uid}).first():
            continue
        salt, digest, iterations = hash_password(str(item["password"]))
        conn.execute(accounts.insert().values(id=uid, username=username, email=username, name=str(item["name"]), role=role, salt=salt, pw_hash=digest, iterations=iterations, disabled=0, must_change=0, builtin=1, created_at=_now(), payload="{}"))


def _init_db(engine: Engine) -> None:
    md.create_all(engine)
    with engine.begin() as conn:
        if engine.dialect.name == "sqlite":
            conn.exec_driver_sql("DROP TRIGGER IF EXISTS audit_no_update")
            conn.exec_driver_sql("DROP TRIGGER IF EXISTS audit_no_delete")
        elif engine.dialect.name == "postgresql":
            conn.exec_driver_sql("DROP TRIGGER IF EXISTS lipi_audit_immutable_trg ON audit_log")
        audit_columns = {column["name"] for column in inspect(engine).get_columns("audit_log")}
        for name, sql_type in (("sequence_no", "INTEGER"), ("prev_hash", "VARCHAR(64)"), ("entry_hash", "VARCHAR(64)")):
            if name not in audit_columns:
                conn.exec_driver_sql(f"ALTER TABLE audit_log ADD COLUMN {name} {sql_type}")
        conn.exec_driver_sql("DROP INDEX IF EXISTS uq_audit_log_sequence_no")
        chain_rows = conn.execute(text("SELECT id,at,actor_id,actor_email,actor_name,event,detail,sequence_no,prev_hash,entry_hash FROM audit_log ORDER BY at,id")).all()
        sequences = [row._mapping["sequence_no"] for row in chain_rows]
        needs_rechain = any(value is None or int(value) != index for index, value in enumerate(sequences, 1)) or any(not row._mapping["entry_hash"] for row in chain_rows)
        if needs_rechain:
            previous = "0" * 64
            # Clear legacy/duplicate values first; some deployments had a unique
            # sequence index already, so assigning the new order in-place could
            # collide with a row that had not yet been moved.
            if chain_rows:
                conn.execute(text("UPDATE audit_log SET sequence_no=NULL"))
            for sequence_no, row in enumerate(chain_rows, 1):
                item = dict(row._mapping)
                canonical = {key: item[key] for key in ("id", "at", "actor_id", "actor_email", "actor_name", "event", "detail")}
                canonical.update({"sequence_no": sequence_no, "prev_hash": previous})
                entry_hash = hashlib.sha256(_json(canonical).encode("utf-8")).hexdigest()
                conn.execute(text("UPDATE audit_log SET sequence_no=:seq,prev_hash=:prev,entry_hash=:hash WHERE id=:id"), {"seq": sequence_no, "prev": previous, "hash": entry_hash, "id": item["id"]})
                previous = entry_hash
            conn.execute(text("DELETE FROM audit_chain_state WHERE id='main'"))
            conn.execute(audit_chain_state.insert().values(id="main", sequence_no=len(chain_rows), last_hash=previous))
        elif not conn.execute(text("SELECT id FROM audit_chain_state WHERE id='main'")).first():
            tail = conn.execute(text("SELECT sequence_no,entry_hash FROM audit_log ORDER BY sequence_no DESC LIMIT 1")).first()
            conn.execute(audit_chain_state.insert().values(id="main", sequence_no=int(tail._mapping["sequence_no"]) if tail else 0, last_hash=str(tail._mapping["entry_hash"]) if tail else "0" * 64))
        conn.exec_driver_sql("CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_log_sequence_no ON audit_log(sequence_no)")
        if not conn.execute(text("SELECT key FROM settings WHERE key='app'")).first():
            conn.execute(settings.insert().values(key="app", value=_json(DEFAULT_CONFIG)))
        _migrate_role_permissions(conn)
        document_columns = {column["name"] for column in inspect(engine).get_columns("documents")}
        if "created_at" not in document_columns:
            conn.exec_driver_sql("ALTER TABLE documents ADD COLUMN created_at INTEGER")
        refresh_columns = {column["name"] for column in inspect(engine).get_columns("refresh_tokens")}
        if "family_id" not in refresh_columns:
            conn.exec_driver_sql("ALTER TABLE refresh_tokens ADD COLUMN family_id VARCHAR(64)")
        kyc_columns = {column["name"] for column in inspect(engine).get_columns("kyc_sessions")}
        if "legal_hold" not in kyc_columns:
            conn.exec_driver_sql("ALTER TABLE kyc_sessions ADD COLUMN legal_hold INTEGER NOT NULL DEFAULT 0")
        for template in TEMPLATES:
            if not conn.execute(text("SELECT id FROM templates WHERE id=:id"), {"id": template["id"]}).first():
                conn.execute(templates.insert().values(id=template["id"], payload=_json(template)))
        if not conn.execute(text("SELECT id FROM fraud_rules WHERE version=1")).first():
            conn.execute(fraud_rules.insert().values(id=str(uuid.uuid4()), version=1, rules_json=_json(DEFAULT_FRAUD_RULES), created_by=None, created_at=_now()))
        _seed_accounts(conn)
        if engine.dialect.name == "sqlite":
            conn.exec_driver_sql("CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END")
            conn.exec_driver_sql("CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END")
        elif engine.dialect.name == "postgresql":
            conn.exec_driver_sql("CREATE OR REPLACE FUNCTION lipi_audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit log is append-only'; END; $$")
            conn.exec_driver_sql("DROP TRIGGER IF EXISTS lipi_audit_immutable_trg ON audit_log")
            conn.exec_driver_sql("CREATE TRIGGER lipi_audit_immutable_trg BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION lipi_audit_immutable()")


def _db_url() -> str:
    value = os.getenv("DATABASE_URL", "sqlite:///backend/data/lipi.sqlite3")
    if value.startswith("postgres://"):
        return value.replace("postgres://", "postgresql+psycopg://", 1)
    return value


def _session(conn: Connection, session_id: str, user: dict[str, Any], allow_all: bool = False) -> dict[str, Any]:
    row = conn.execute(text("SELECT * FROM kyc_sessions WHERE id=:id"), {"id": session_id}).first()
    if not row:
        raise HTTPException(404, "KYC session not found")
    result = dict(row._mapping)
    if result["owner_id"] != user["id"] and not allow_all:
        raise HTTPException(404, "KYC session not found")
    if result["expires_at"] <= _now() and result["status"] not in {"passed", "rejected", "expired"}:
        conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == session_id).values(status="expired"))
        result["status"] = "expired"
        _append_audit(conn, user, "kyc_session_expired", f"session_id={session_id}")
    try:
        result["consent"] = _open_json(result.pop("consent_json"), b"kyc-consent:"+session_id.encode())
        result["purpose"] = _open_json(result["purpose"], b"kyc-purpose:"+session_id.encode())
        result["device"] = _open_json(result.pop("device_json"), b"kyc-device:"+session_id.encode())
    except Exception as exc: raise HTTPException(503, "KYC session encryption key is unavailable") from exc
    return result


def _session_device_links(session: dict[str, Any], session_id: str) -> dict[str, str]:
    device = session.get("device") or {}
    exempt = bool(device.get("branch_device_exempt"))
    links = {"session": session_id, "branch_device_exempt": str(exempt)}
    if not exempt and device.get("device_id"):
        links["device"] = str(device["device_id"])
    return links


def _step(conn: Connection, session_id: str, step: str, status: str, evidence: dict[str, Any] | None = None, score: float | None = None, reviewer: str | None = None) -> None:
    step_id = str(uuid.uuid4())
    conn.execute(kyc_steps.insert().values(id=step_id, session_id=session_id, step=step, status=status, score=None if score is None else str(score), evidence_json=_seal_json(evidence or {}, b"kyc-step:" + session_id.encode() + b":" + step_id.encode()), reviewer_id=reviewer, created_at=_now()))


def _steps(conn: Connection, session_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(text("SELECT * FROM kyc_steps WHERE session_id=:sid ORDER BY created_at,id"), {"sid": session_id}).all()
    result = []
    for row in rows:
        item = dict(row._mapping)
        try: evidence = _open_json(item["evidence_json"], b"kyc-step:" + session_id.encode() + b":" + item["id"].encode())
        except Exception as exc: raise HTTPException(503, "KYC evidence encryption key is unavailable") from exc
        result.append({**item, "score": float(item["score"]) if item["score"] else None, "evidence": evidence})
    return result


def _run_kyc_retention_sweep(conn: Connection, app: FastAPI, actor: dict[str, Any], now: int | None = None, session_id: str | None = None) -> dict[str, Any]:
    now = now or _now(); days = max(0, min(3650, int(_config(conn).get("kyc", {}).get("raw_image_retention_days", 90))))
    cutoff = now - days * 86400; expired_refs: list[tuple[str, str, str, bool]] = []
    held_sessions = {row._mapping["id"] for row in conn.execute(text("SELECT id FROM kyc_sessions WHERE legal_hold=1")).all()}
    if session_id and session_id in held_sessions:
        _append_audit(conn, actor, "kyc_retention_legal_hold_blocked", f"session_id={session_id}")
        return {"deleted_image_blobs": 0, "sessions_updated": 0, "retention_days": days, "cutoff": cutoff, "blocked_legal_hold": 1, "pending_blob_keys": []}
    blocked_holds = 0
    query = "SELECT * FROM kyc_steps"; params: dict[str, Any] = {}
    if session_id:
        query += " WHERE session_id=:sid"; params["sid"] = session_id
    for row in conn.execute(text(query + " ORDER BY created_at,id"), params).all():
        item = dict(row._mapping)
        if int(item["created_at"]) > cutoff: continue
        if item["session_id"] in held_sessions:
            blocked_holds += 1; continue
        try: evidence = _open_json(item["evidence_json"], b"kyc-step:" + item["session_id"].encode() + b":" + item["id"].encode())
        except Exception as exc: raise HTTPException(503, "Retention sweep stopped because KYC evidence could not be decrypted") from exc
        key = evidence.get("blob_key") if isinstance(evidence, dict) else None
        if not key: continue
        encrypted_blob = app.state.blobs.get(key)
        existed = encrypted_blob is not None
        if existed:
            try: _decrypt_data(encrypted_blob, b"kyc:" + item["session_id"].encode())
            except Exception as exc: raise HTTPException(503, "Retention sweep stopped because a raw evidence blob could not be decrypted") from exc
        expired_refs.append((item["session_id"], item["id"], key, existed))
        evidence["blob_key"] = None; evidence["raw_image_deleted"] = True; evidence["retention_deleted_at"] = now
        conn.execute(kyc_steps.update().where(kyc_steps.c.id == item["id"]).values(evidence_json=_seal_json(evidence, b"kyc-step:" + item["session_id"].encode() + b":" + item["id"].encode())))
    sessions_touched = set()
    for sid, _step_id, key, _existed in expired_refs:
        sessions_touched.add(sid)
        for row in conn.execute(text("SELECT * FROM wallet_items")).all():
            wallet = dict(row._mapping)
            try: credential = json.loads(_decrypt_data(base64.b64decode(wallet["encrypted_payload"]), b"wallet:" + wallet["owner_id"].encode()))
            except Exception as exc: raise HTTPException(503, "Retention sweep stopped because a wallet evidence reference could not be decrypted") from exc
            if credential.get("photo_ref") == key:
                credential.pop("photo_ref", None); credential["photo_retention_deleted"] = True
                encrypted = _encrypt_data(_json(credential).encode(), b"wallet:" + wallet["owner_id"].encode())
                conn.execute(wallet_items.update().where(wallet_items.c.id == wallet["id"]).values(encrypted_payload=base64.b64encode(encrypted).decode()))
    for sid in sorted(sessions_touched):
        _step(conn, sid, "retention_deletion", "completed", {"deleted_image_blobs": sum(1 for item in expired_refs if item[0] == sid and item[3]), "retention_days": days, "at": now}, None, actor["id"])
        conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == sid).values(version=kyc_sessions.c.version + 1))
    deleted_count = sum(1 for item in expired_refs if item[3])
    _append_audit(conn, actor, "kyc_retention_sweep", f"sessions={len(sessions_touched)}; blobs={deleted_count}; retention_days={days}; legal_hold_blocked={blocked_holds}")
    return {"deleted_image_blobs": deleted_count, "sessions_updated": len(sessions_touched), "retention_days": days, "cutoff": cutoff, "blocked_legal_hold": blocked_holds, "pending_blob_keys": [item[2] for item in expired_refs if item[3]]}


def _delete_retained_blobs(app: FastAPI, conn: Connection, actor: dict[str, Any], result: dict[str, Any]) -> None:
    failures = 0
    for key in result.pop("pending_blob_keys", []):
        try: app.state.blobs.delete(key)
        except Exception:
            failures += 1
            logger.error("kyc_retention_blob_delete_failed key_hash=%s", hashlib.sha256(str(key).encode()).hexdigest()[:16])
    if failures:
        with conn.begin():
            _append_audit(conn, actor, "kyc_retention_delete_failed", f"failures={failures}")
        raise HTTPException(503, f"Retention metadata committed; {failures} raw image deletion(s) failed")
    result["deleted_image_blobs"] = result.get("deleted_image_blobs", 0)


def _risk(conn: Connection, session: dict[str, Any], extracted: dict[str, Any], doc_expired: bool = False) -> dict[str, Any]:
    reasons: list[str] = []
    config = _config(conn).get("kyc", {})
    try:
        dob = datetime.strptime(str(extracted.get("dob", "")), "%Y-%m-%d").date()
        age = (date.today() - dob).days // 365
        if age < int(config.get("min_age", 18)):
            reasons.append("age_below_minimum")
    except (ValueError, TypeError):
        if extracted.get("dob"):
            reasons.append("dob_unparsed")
    if doc_expired:
        reasons.append("document_expired")
    address = " ".join(str(extracted.get("address") or "").casefold().split())
    declared_address = " ".join(str(session.get("consent", {}).get("declared_address") or "").casefold().split())
    if address and declared_address and address != declared_address:
        reasons.append("address_mismatch")
    nid = re_sub_digits(str(extracted.get("nid", "")))
    if nid:
        for other in conn.execute(text("SELECT id FROM kyc_sessions WHERE id<>:id AND status IN ('in_progress','review','passed','manual_review')"), {"id": session["id"]}).all():
            for step in _steps(conn, other._mapping["id"]):
                evidence = step.get("evidence", {})
                extracted_fields = evidence.get("extraction", {}).get("fields", []) if isinstance(evidence, dict) else []
                other_nid = next((re_sub_digits(str(f.get("value", ""))) for f in extracted_fields if f.get("key") == "nid"), "")
                if other_nid and other_nid == nid:
                    reasons.append("possible_duplicate_nid")
                    break
            if "possible_duplicate_nid" in reasons: break
    attempts = int(config.get("tier_limits", {}).get(session["tier"], {}).get("attempts", 5))
    previous_attempts = conn.execute(text("SELECT COUNT(*) FROM kyc_sessions WHERE owner_id=:uid AND created_at>=:since AND id<>:id"), {"uid": session["owner_id"], "since": _now() - 86400, "id": session["id"]}).scalar_one()
    if previous_attempts >= attempts:
        reasons.append("attempt_limit")
    device_info = session.get("device", {})
    device_id = device_info.get("device_id")
    ip_signal = device_info.get("ip_signal")
    if (device_id or ip_signal) and not device_info.get("branch_device_exempt"):
        fraud_config = _config(conn).get("fraud", {})
        since = _now() - max(300, min(365 * 86400, int(fraud_config.get("link_window_seconds", 86400))))
        other_sessions = conn.execute(text("SELECT id,device_json FROM kyc_sessions WHERE owner_id<>:uid AND created_at>=:since"), {"uid": session["owner_id"], "since": since}).all()
        reused_devices: set[str] = set(); reused_networks: set[str] = set()
        for row in other_sessions:
            try: other_device = _open_json(row._mapping["device_json"], b"kyc-device:" + row._mapping["id"].encode())
            except Exception: continue
            if device_id and other_device.get("device_id") == device_id:
                reused_devices.add(row._mapping["id"])
            if ip_signal and other_device.get("ip_signal") == ip_signal:
                reused_networks.add(row._mapping["id"])
        if len(reused_devices) >= int(fraud_config.get("device_velocity_threshold", 5)):
            reasons.append("device_reuse")
        if len(reused_networks) >= int(fraud_config.get("phone_velocity_threshold", 5)):
            reasons.append("network_signal_reuse")
    score = min(100, len(reasons) * 25)
    return {"score": score, "reasons": reasons, "route": "reject" if "document_expired" in reasons or "age_below_minimum" in reasons else "manual_review" if reasons else "auto_approve"}


def re_sub_digits(value: str) -> str:
    import re
    return re.sub(r"\D", "", value.translate(str.maketrans("০১২৩৪৫৬৭৮৯", "0123456789")))


def _document_quality(data: bytes) -> dict[str, Any]:
    try:
        image = Image.open(io.BytesIO(data)).convert("RGB")
        width, height = image.size
        gray = image.convert("L")
        brightness = float(ImageStat.Stat(gray).mean[0])
        edge = float(ImageStat.Stat(gray.filter(ImageFilter.FIND_EDGES)).mean[0])
        histogram = gray.histogram(); pixels = max(1, width * height)
        glare = sum(histogram[248:]) / pixels
        flags = []
        if min(width, height) < 720: flags.append("low_resolution")
        if brightness < 45: flags.append("low_light")
        if brightness > 220 or glare > 0.16: flags.append("glare_or_overexposure")
        if edge < 8: flags.append("possible_blur")
        return {"width": width, "height": height, "brightness": round(brightness, 1), "sharpness_proxy": round(edge, 1), "glare_fraction": round(glare, 4), "dpi": image.info.get("dpi"), "flags": flags, "method": "basic image metrics; not a validated document-quality model"}
    except Exception:
        return {"flags": ["image_decode_failed"], "method": "basic image metrics; not a validated document-quality model"}


def _mrz_check_digit(value: str, digit: str) -> bool:
    try: expected = int(digit)
    except (ValueError, TypeError): return False
    weights = [7, 3, 1]; alphabet = {"<": 0, **{str(i): i for i in range(10)}, **{chr(65 + i): 10 + i for i in range(26)}}
    try: total = sum(alphabet[ch] * weights[i % 3] for i, ch in enumerate(value))
    except KeyError: return False
    return total % 10 == expected


def parse_mrz(text_value: str) -> dict[str, Any]:
    lines = [line.strip().replace(" ", "").upper() for line in text_value.splitlines() if "<" in line and len(line.strip()) >= 30]
    if len(lines) < 2: return {"status": "not_found", "checks": []}
    line = lines[-1]
    if len(line) < 28: return {"status": "invalid_length", "checks": []}
    checks = [{"field": "document_number", "valid": _mrz_check_digit(line[0:9], line[9])},
              {"field": "date_of_birth", "valid": _mrz_check_digit(line[13:19], line[19])},
              {"field": "expiry", "valid": _mrz_check_digit(line[21:27], line[27])}]
    return {"status": "parsed", "checks": checks, "all_valid": all(c["valid"] for c in checks)}


def create_app(database_url: str | None = None, recognizer: Recognizer | None = None, blob_store: BlobStore | None = None) -> FastAPI:
    url = database_url or _db_url()
    if url.startswith("sqlite:///"):
        from pathlib import Path
        path = Path(url.removeprefix("sqlite:///"))
        if str(path) != ":memory:":
            path.parent.mkdir(parents=True, exist_ok=True)
    kwargs = {"connect_args": {"check_same_thread": False}} if url.startswith("sqlite") else {}
    engine = create_engine(url, future=True, pool_pre_ping=True, **kwargs)
    _init_db(engine)
    app = FastAPI(title="Mind DMS API", version="1.0.0", docs_url="/api/docs")
    app.state.engine = engine
    app.state.recognizer = recognizer or default_recognizer()
    app.state.blobs = blob_store or BlobStore()
    app.state.rate = {}
    app.state.face_verifier = None
    app.state.pad_provider = None
    app.state.document_verifier = None
    app.state.screening_provider = None
    app.state.nid_provider = None
    app.state.core_banking_provider = None
    app.state.fraud_signal_provider = None
    if os.getenv("LIPI_MOCK_PROVIDERS", "").lower() == "true":
        app.state.document_verifier = MockDocumentVerifier()
        app.state.face_verifier = MockFaceVerifier()
        app.state.pad_provider = MockPADProvider()
        app.state.screening_provider = MockIntegrationProvider("synthetic screening hook")
        app.state.nid_provider = MockIntegrationProvider("synthetic NID hook")
        app.state.core_banking_provider = MockIntegrationProvider("synthetic core-banking hook")
        app.state.fraud_signal_provider = MockFraudSignalProvider()
    origins = [x.strip() for x in os.getenv("CORS_ORIGINS", "").split(",") if x.strip()]
    if origins:
        app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"])

    def db_dep(request: Request):
        with request.app.state.engine.connect() as conn:
            transaction = conn.begin()
            try:
                yield conn
            except Exception:
                if getattr(request.state, "persist_denial_audit", False):
                    transaction.commit()
                elif transaction.is_active:
                    transaction.rollback()
                raise
            else:
                if transaction.is_active:
                    transaction.commit()

    def auth_dep(request: Request, authorization: str | None = Header(default=None), conn: Connection = Depends(db_dep)):
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Sign-in required")
        try:
            claims = read_token(authorization[7:])
        except (ValueError, RuntimeError):
            raise HTTPException(401, "Session expired; sign in again")
        jti = str(claims.get("jti", ""))
        if not jti or conn.execute(text("SELECT 1 FROM revoked_access_tokens WHERE jti=:jti"), {"jti": jti}).first():
            raise HTTPException(401, "Session revoked; sign in again")
        family_id = str(claims.get("fid", ""))
        if family_id:
            family = conn.execute(text("SELECT revoked_at,expires_at FROM auth_token_families WHERE id=:id"), {"id": family_id}).first()
            if not family or family._mapping["revoked_at"] or int(family._mapping["expires_at"]) <= _now():
                raise HTTPException(401, "Session family is unavailable; sign in again")
        row = conn.execute(text("SELECT * FROM accounts WHERE id=:id"), {"id": claims.get("sub")}).first()
        if not row or row._mapping["disabled"]:
            raise HTTPException(401, "Account is unavailable")
        request.state.jwt_claims = claims
        return _public_account(dict(row._mapping))

    def need(permission: str):
        def dependency(request: Request, user: dict[str, Any] = Depends(auth_dep), conn: Connection = Depends(db_dep)):
            try:
                _require(conn, user, permission)
            except HTTPException as exc:
                if exc.status_code == 403:
                    _record_fraud_check(conn, user, "dms", {"role_escalation_attempt": True}, [], {}, {}, "role_escalation_attempt")
                    request.state.persist_denial_audit = True
                raise
            return user
        return dependency

    @app.get("/api/health")
    def health(conn: Connection = Depends(db_dep)):
        config = _config(conn)
        mock_mode = os.getenv("LIPI_MOCK_PROVIDERS", "").lower() == "true" or any(isinstance(provider, (MockDocumentVerifier, MockFaceVerifier, MockPADProvider, MockIntegrationProvider, MockFraudSignalProvider)) for provider in (app.state.document_verifier, app.state.face_verifier, app.state.pad_provider, app.state.screening_provider, app.state.nid_provider, app.state.core_banking_provider, app.state.fraud_signal_provider) if provider is not None)
        providers_ready = all((app.state.document_verifier, app.state.face_verifier, app.state.pad_provider))
        production_ready = providers_ready and not mock_mode
        return {"status": "ok" if production_ready else "not_ready", "production_ready": production_ready,
                "mock_providers_active": mock_mode, "model": ai_model_name(), "ai_enabled": bool(config.get("allowAI")),
                "openai_configured": ai_configured(), "ai_configured": ai_configured(), "face_verifier": "configured" if app.state.face_verifier else "not configured",
                "document_verifier": "configured" if app.state.document_verifier else "not configured",
                "pad_provider": "configured" if app.state.pad_provider else "not configured", "standards_position": "designed for ISO/IEC 30107-3 presentation-attack evaluation"}

    @app.get("/api/overview")
    def overview(user: dict[str, Any] = Depends(need("dash.view")), conn: Connection = Depends(db_dep)):
        """Return role-scoped aggregate activity without record content or workforce counts."""
        now = _now()
        overview_tz = ZoneInfo(os.getenv("LIPI_TIMEZONE", "Asia/Dhaka"))
        today = datetime.fromtimestamp(now, timezone.utc).astimezone(overview_tz).date()
        first_day = today - timedelta(days=13)
        first_timestamp = int(datetime.combine(first_day, datetime.min.time(), overview_tz).timestamp())
        day_keys = [(first_day + timedelta(days=index)).isoformat() for index in range(14)]
        daily = {key: {"date": key, "documents_processed": 0, "icr_jobs": 0,
                       "icr_straight_through": 0, "ocr_jobs": 0, "form_jobs": 0,
                       "review_items_created": 0, "kyc_sessions": None,
                       "fraud_alerts": None, "vault_documents_filed": 0}
                 for key in day_keys}
        see_all_documents = _perm(conn, user, "dig.all")
        if _perm(conn, user, "dig.view"):
            usage_scope = "" if see_all_documents else "user_id=:uid AND "
            params = {} if see_all_documents else {"uid": user["id"]}
            documents_scanned = int(conn.execute(text(f"SELECT COUNT(*) FROM recognition_usage WHERE {usage_scope}mode IN ('ocr','icr','form')"), params).scalar_one())
            icr_jobs = int(conn.execute(text(f"SELECT COUNT(*) FROM recognition_usage WHERE {usage_scope}mode='icr'"), params).scalar_one())
            document_scope = "" if see_all_documents else " WHERE owner_id=:uid"
            vault_documents = int(conn.execute(text("SELECT COUNT(*) FROM documents" + document_scope), params).scalar_one())
            review_scope = "" if see_all_documents else " AND user_id=:uid"
            review_params = {} if see_all_documents else {"uid": user["id"]}
            review_queue_count = int(conn.execute(text("SELECT COUNT(*) FROM review_items WHERE status='open'" + review_scope), review_params).scalar_one())
            recognition_rows = conn.execute(text(
                f"SELECT id,at,mode FROM recognition_usage WHERE {usage_scope}at>=:since AND mode IN ('ocr','icr','form') ORDER BY at"
            ), {**params, "since": first_timestamp}).all()
            history_review_scope = "" if see_all_documents else " WHERE user_id=:uid"
            history_review_params = {} if see_all_documents else {"uid": user["id"]}
            reviewed_recognitions = {str(row[0]) for row in conn.execute(text(
                "SELECT DISTINCT recognition_id FROM review_items" + history_review_scope
            ), history_review_params).all()}
            for row in recognition_rows:
                item = row._mapping
                day = datetime.fromtimestamp(int(item["at"]), timezone.utc).astimezone(overview_tz).date().isoformat()
                if day not in daily:
                    continue
                record = daily[day]
                mode = str(item["mode"])
                record["documents_processed"] += 1
                record[{"ocr": "ocr_jobs", "icr": "icr_jobs", "form": "form_jobs"}[mode]] += 1
                if mode in {"icr", "form"} and str(item["id"]) not in reviewed_recognitions:
                    record["icr_straight_through"] += 1
            review_rows = conn.execute(text(
                "SELECT created_at FROM review_items WHERE created_at>=:since" + review_scope
            ), {**review_params, "since": first_timestamp}).all()
            for row in review_rows:
                day = datetime.fromtimestamp(int(row[0]), timezone.utc).astimezone(overview_tz).date().isoformat()
                if day in daily:
                    daily[day]["review_items_created"] += 1
            vault_rows = conn.execute(text(
                "SELECT created_at FROM documents WHERE created_at>=:since" + ("" if see_all_documents else " AND owner_id=:uid")
            ), {**params, "since": first_timestamp}).all()
            for row in vault_rows:
                day = datetime.fromtimestamp(int(row[0]), timezone.utc).astimezone(overview_tz).date().isoformat()
                if day in daily:
                    daily[day]["vault_documents_filed"] += 1
        else:
            documents_scanned = icr_jobs = vault_documents = review_queue_count = None

        kyc_sessions_by_status: dict[str, int] | None = None
        if _perm(conn, user, "kyc.report"):
            statuses = {"in_progress": 0, "review": 0, "manual_review": 0, "passed": 0, "rejected": 0, "expired": 0}
            for item in daily.values(): item["kyc_sessions"] = 0
            for row in conn.execute(text("SELECT status,COUNT(*) AS n FROM kyc_sessions GROUP BY status")).all():
                statuses[str(row._mapping["status"])] = int(row._mapping["n"])
            kyc_sessions_by_status = statuses
            for row in conn.execute(text("SELECT created_at FROM kyc_sessions WHERE created_at>=:since"), {"since": first_timestamp}).all():
                day = datetime.fromtimestamp(int(row[0]), timezone.utc).astimezone(overview_tz).date().isoformat()
                if day in daily:
                    daily[day]["kyc_sessions"] += 1

        fraud_alerts: dict[str, Any] | None = None
        if _perm(conn, user, "fraud.view"):
            by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            open_count = 0
            for item in daily.values(): item["fraud_alerts"] = 0
            for row in conn.execute(text("SELECT severity,COUNT(*) AS n FROM fraud_alerts WHERE status IN ('open','investigating') GROUP BY severity")).all():
                severity = str(row._mapping["severity"])
                count = int(row._mapping["n"])
                by_severity[severity] = count
                open_count += count
            fraud_alerts = {"open": open_count, "by_severity": by_severity}
            for row in conn.execute(text("SELECT created_at FROM fraud_alerts WHERE created_at>=:since"), {"since": first_timestamp}).all():
                day = datetime.fromtimestamp(int(row[0]), timezone.utc).astimezone(overview_tz).date().isoformat()
                if day in daily:
                    daily[day]["fraud_alerts"] += 1

        activity_scope = "" if _perm(conn, user, "adm.audit") else " WHERE actor_id=:uid"
        activity_params = {"n": 10} if _perm(conn, user, "adm.audit") else {"uid": user["id"], "n": 10}
        recent_activity = [
            {"at": int(row._mapping["at"]), "event": str(row._mapping["event"])}
            for row in conn.execute(text("SELECT at,event FROM audit_log" + activity_scope + " ORDER BY at DESC,sequence_no DESC LIMIT :n"), activity_params).all()
        ]
        current_day = daily[today.isoformat()]
        return {"documents_scanned": documents_scanned, "icr_jobs": icr_jobs,
                "documents_processed_today": current_day["documents_processed"] if documents_scanned is not None else None,
                "icr_straight_through_today": current_day["icr_straight_through"] if documents_scanned is not None else None,
                "kyc_sessions_by_status": kyc_sessions_by_status, "fraud_alerts": fraud_alerts,
                "review_queue_count": review_queue_count, "vault_documents": vault_documents,
                "daily_metrics": [daily[key] for key in day_keys], "recent_activity": recent_activity}

    @app.post("/api/auth/login")
    def login(body: LoginIn, request: Request, conn: Connection = Depends(db_dep)):
        now = _now(); key = body.username.strip().lower(); remote_ip = request.client.host if request.client else "unknown"
        username_hash = hashlib.sha256((key + "\0" + _ip_signal(remote_ip)).encode()).hexdigest()
        rate_row = conn.execute(text("SELECT attempts_json FROM auth_rate_limits WHERE username_hash=:hash"), {"hash": username_hash}).first()
        saved_state = _loads(rate_row._mapping["attempts_json"], []) if rate_row else []
        if isinstance(saved_state, dict):
            raw_attempts = saved_state.get("attempts", [])
            next_allowed_at = int(saved_state.get("next_allowed_at", 0) or 0)
        else:
            raw_attempts = saved_state
            next_allowed_at = 0
        bucket = [int(t) for t in raw_attempts if now - int(t) < 600]
        if next_allowed_at > now:
            retry = max(1, next_allowed_at - now)
            return JSONResponse({"detail": "Sign-in is temporarily delayed for this username and source."}, status_code=429, headers={"Retry-After": str(retry)})
        row = conn.execute(text("SELECT * FROM accounts WHERE username=:username OR email=:username"), {"username": key}).first()
        if not row:
            bucket.append(now); delay = min(60, 2 ** max(0, len(bucket) - 5)) if len(bucket) >= 5 else 0
            _save_login_attempts(conn, username_hash, {"attempts": bucket, "next_allowed_at": now + delay}, now); _append_audit(conn, None, "signin_failed", "unknown account")
            return JSONResponse({"detail": "Username or password is incorrect"}, status_code=401)
        acc = dict(row._mapping)
        if acc["disabled"] or not verify_password(body.password, acc["salt"], acc["pw_hash"], acc["iterations"]):
            bucket.append(now); delay = min(60, 2 ** max(0, len(bucket) - 5)) if len(bucket) >= 5 else 0
            _save_login_attempts(conn, username_hash, {"attempts": bucket, "next_allowed_at": now + delay}, now); _append_audit(conn, {"id": acc["id"], "email": acc["email"], "name": acc["name"]}, "signin_failed", "invalid credential or disabled account")
            return JSONResponse({"detail": "Username or password is incorrect"}, status_code=401)
        conn.execute(auth_rate_limits.delete().where(auth_rate_limits.c.username_hash == username_hash))
        user = _public_account(acc); _append_audit(conn, user, "signin", "")
        family_id = str(uuid.uuid4()); family_expires = now + 30 * 86400
        conn.execute(auth_token_families.insert().values(id=family_id, user_id=acc["id"], created_at=now, expires_at=family_expires, revoked_at=None))
        access = issue_token(acc["id"], acc["role"], family_id=family_id)
        refresh = secrets.token_urlsafe(48); refresh_id = str(uuid.uuid4())
        conn.execute(refresh_tokens.insert().values(id=refresh_id, token_hash=hashlib.sha256(refresh.encode()).hexdigest(), user_id=acc["id"], created_at=now, expires_at=min(now + 7 * 86400, family_expires), revoked_at=None, rotated_to=None, family_id=family_id))
        return {"access_token": access, "refresh_token": refresh, "expires_in": 900, "token_type": "bearer", "session_expires_at": family_expires, "user": user}

    @app.post("/api/auth/refresh")
    def refresh(body: RefreshIn, conn: Connection = Depends(db_dep)):
        digest = hashlib.sha256(body.refresh_token.encode()).hexdigest(); now = _now()
        row = conn.execute(text("SELECT r.*,a.role,a.disabled FROM refresh_tokens r JOIN accounts a ON a.id=r.user_id WHERE r.token_hash=:hash"), {"hash": digest}).first()
        if not row:
            return JSONResponse({"detail": "Refresh session is unavailable; sign in again"}, status_code=401)
        old = dict(row._mapping)
        if old["revoked_at"]:
            if old.get("family_id"):
                conn.execute(auth_token_families.update().where(auth_token_families.c.id == old["family_id"]).where(auth_token_families.c.revoked_at.is_(None)).values(revoked_at=now))
                conn.execute(refresh_tokens.update().where(refresh_tokens.c.family_id == old["family_id"]).where(refresh_tokens.c.revoked_at.is_(None)).values(revoked_at=now))
                _append_audit(conn, {"id": old["user_id"]}, "token_family_reuse_revoked", "A previously rotated refresh token was reused")
            return JSONResponse({"detail": "Refresh session reuse revoked the session; sign in again"}, status_code=401)
        family = conn.execute(text("SELECT expires_at,revoked_at FROM auth_token_families WHERE id=:id"), {"id": old.get("family_id")}).first() if old.get("family_id") else None
        if int(old["expires_at"]) <= now or old["disabled"] or (old.get("family_id") and (not family or family._mapping["revoked_at"] or int(family._mapping["expires_at"]) <= now)):
            if old.get("family_id") and family and int(family._mapping["expires_at"]) <= now:
                conn.execute(auth_token_families.update().where(auth_token_families.c.id == old["family_id"]).where(auth_token_families.c.revoked_at.is_(None)).values(revoked_at=now))
                conn.execute(refresh_tokens.update().where(refresh_tokens.c.family_id == old["family_id"]).where(refresh_tokens.c.revoked_at.is_(None)).values(revoked_at=now))
            return JSONResponse({"detail": "Refresh session is unavailable; sign in again"}, status_code=401)
        family_expires = int(family._mapping["expires_at"]) if family else now + 7 * 86400
        new_refresh = secrets.token_urlsafe(48); new_id = str(uuid.uuid4())
        changed = conn.execute(refresh_tokens.update().where(refresh_tokens.c.id == old["id"]).where(refresh_tokens.c.revoked_at.is_(None)).where(refresh_tokens.c.expires_at > now).values(revoked_at=now, rotated_to=new_id))
        if changed.rowcount != 1:
            return JSONResponse({"detail": "Refresh session is unavailable; sign in again"}, status_code=401)
        conn.execute(refresh_tokens.insert().values(id=new_id, token_hash=hashlib.sha256(new_refresh.encode()).hexdigest(), user_id=old["user_id"], created_at=now, expires_at=min(now + 7 * 86400, family_expires), revoked_at=None, rotated_to=None, family_id=old.get("family_id")))
        access = issue_token(old["user_id"], old["role"], family_id=old.get("family_id"))
        _append_audit(conn, {"id": old["user_id"]}, "token_refresh", "rotating refresh token")
        return {"access_token": access, "refresh_token": new_refresh, "expires_in": 900, "token_type": "bearer"}

    @app.post("/api/auth/logout")
    def logout(body: RefreshIn, request: Request, conn: Connection = Depends(db_dep)):
        now = _now(); digest = hashlib.sha256(body.refresh_token.encode()).hexdigest()
        row = conn.execute(text("SELECT * FROM refresh_tokens WHERE token_hash=:hash"), {"hash": digest}).first()
        actor = None
        if row:
            item = dict(row._mapping); actor_row = conn.execute(text("SELECT id,email,name FROM accounts WHERE id=:id"), {"id": item["user_id"]}).first()
            if actor_row: actor = dict(actor_row._mapping)
            if item.get("family_id"):
                conn.execute(auth_token_families.update().where(auth_token_families.c.id == item["family_id"]).where(auth_token_families.c.revoked_at.is_(None)).values(revoked_at=now))
                conn.execute(refresh_tokens.update().where(refresh_tokens.c.family_id == item["family_id"]).where(refresh_tokens.c.revoked_at.is_(None)).values(revoked_at=now))
            else:
                conn.execute(refresh_tokens.update().where(refresh_tokens.c.id == item["id"]).values(revoked_at=item["revoked_at"] or now))
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            try:
                claims = read_token(auth[7:]); exp = int(claims.get("exp", 0)); jti = str(claims.get("jti", ""))
                if jti and exp > now and not conn.execute(text("SELECT 1 FROM revoked_access_tokens WHERE jti=:jti"), {"jti": jti}).first():
                    conn.execute(revoked_access_tokens.insert().values(jti=jti, expires_at=exp, revoked_at=now))
            except (ValueError, RuntimeError): pass
        if actor: _append_audit(conn, actor, "signout", "refresh and current access token revoked")
        return {"ok": True}

    @app.get("/api/auth/me")
    def me(user: dict[str, Any] = Depends(auth_dep), conn: Connection = Depends(db_dep)):
        if user["role"] in {"superadmin", "owner"}:
            permissions = sorted(ALL)
            return {**user, "permissions": permissions}
        roles = _config(conn).get("roles") or DEFAULT_ROLES
        role = roles.get(user["role"])
        permissions = role.get("perms") if isinstance(role, dict) and isinstance(role.get("perms"), list) else DEFAULT_ROLES.get(user["role"], {}).get("perms", [])
        return {**user, "permissions": permissions}

    @app.post("/api/auth/change-password")
    def change_password(body: dict[str, str], request: Request, user: dict[str, Any] = Depends(auth_dep), conn: Connection = Depends(db_dep)):
        current, new = body.get("current_password", ""), body.get("new_password", "")
        row = conn.execute(text("SELECT * FROM accounts WHERE id=:id"), {"id": user["id"]}).first(); acc = dict(row._mapping)
        if not verify_password(current, acc["salt"], acc["pw_hash"], acc["iterations"]):
            raise HTTPException(400, "Current password is incorrect")
        if len(new) < 8 or not any(c.isalpha() for c in new) or not any(c.isdigit() for c in new):
            raise HTTPException(422, "Use at least eight characters, including letters and numbers")
        salt, digest, iters = hash_password(new)
        conn.execute(accounts.update().where(accounts.c.id == user["id"]).values(salt=salt, pw_hash=digest, iterations=iters, must_change=0))
        conn.execute(refresh_tokens.update().where(refresh_tokens.c.user_id == user["id"]).where(refresh_tokens.c.revoked_at.is_(None)).values(revoked_at=_now()))
        claims = getattr(request.state, "jwt_claims", {})
        jti, expires_at = str(claims.get("jti", "")), int(claims.get("exp", 0))
        if jti and expires_at > _now() and not conn.execute(text("SELECT 1 FROM revoked_access_tokens WHERE jti=:jti"), {"jti": jti}).first():
            conn.execute(revoked_access_tokens.insert().values(jti=jti, expires_at=expires_at, revoked_at=_now()))
        _append_audit(conn, user, "password_change", "")
        return {"ok": True}

    @app.get("/api/accounts")
    def list_accounts(user: dict[str, Any] = Depends(need("adm.users")), conn: Connection = Depends(db_dep)):
        return [_public_account(dict(r._mapping)) for r in conn.execute(text("SELECT * FROM accounts ORDER BY created_at,id")).all()]

    @app.post("/api/accounts")
    def create_account(body: AccountIn, user: dict[str, Any] = Depends(need("adm.users")), conn: Connection = Depends(db_dep)):
        username = body.username.strip().lower(); cfg_roles = _config(conn).get("roles", DEFAULT_ROLES)
        if body.role not in cfg_roles or body.role in {"superadmin", "owner"}: raise HTTPException(422, "Invalid role")
        if len(body.password) < 8 or not any(c.isalpha() for c in body.password) or not any(c.isdigit() for c in body.password): raise HTTPException(422, "Temporary password must use letters and numbers")
        if conn.execute(text("SELECT id FROM accounts WHERE username=:u OR email=:u"), {"u": username}).first(): raise HTTPException(409, "Account already exists")
        salt, digest, iters = hash_password(body.password); uid = account_id(username)
        conn.execute(accounts.insert().values(id=uid, username=username, email=username, name=body.name.strip(), role=body.role, salt=salt, pw_hash=digest, iterations=iters, disabled=0, must_change=1, builtin=0, created_at=_now(), payload=_json({"branch_id": body.branch_id} if body.branch_id else {})))
        _append_audit(conn, user, "user_add", f"{username} role={body.role}")
        row = conn.execute(text("SELECT * FROM accounts WHERE id=:id"), {"id": uid}).first()
        return _public_account(dict(row._mapping))

    @app.patch("/api/accounts/{account_id_value}")
    def patch_account(account_id_value: str, body: dict[str, Any], user: dict[str, Any] = Depends(need("adm.users")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT * FROM accounts WHERE id=:id"), {"id": account_id_value}).first()
        if not row: raise HTTPException(404, "Account not found")
        acc = dict(row._mapping)
        if acc["builtin"]: raise HTTPException(403, "Built-in accounts cannot be changed here")
        values: dict[str, Any] = {}
        if "role" in body:
            roles = _config(conn).get("roles", DEFAULT_ROLES)
            if body["role"] not in roles or body["role"] in {"superadmin", "owner"}: raise HTTPException(422, "Invalid role")
            values["role"] = body["role"]
        if "disabled" in body: values["disabled"] = int(bool(body["disabled"]))
        if "password" in body:
            pw = str(body["password"])
            if len(pw) < 8 or not any(c.isalpha() for c in pw) or not any(c.isdigit() for c in pw): raise HTTPException(422, "Password policy failed")
            salt, digest, iters = hash_password(pw); values.update(salt=salt, pw_hash=digest, iterations=iters, must_change=1)
        if values: conn.execute(accounts.update().where(accounts.c.id == account_id_value).values(**values))
        _append_audit(conn, user, "user_update", f"{acc['username']} fields={','.join(sorted(values))}")
        updated = conn.execute(text("SELECT * FROM accounts WHERE id=:id"), {"id": account_id_value}).first()
        return _public_account(dict(updated._mapping))

    @app.delete("/api/accounts/{account_id_value}")
    def delete_account(account_id_value: str, user: dict[str, Any] = Depends(need("adm.users")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT * FROM accounts WHERE id=:id"), {"id": account_id_value}).first()
        if not row: raise HTTPException(404, "Account not found")
        if row._mapping["builtin"] or account_id_value == user["id"]: raise HTTPException(403, "Account cannot be removed")
        conn.execute(accounts.delete().where(accounts.c.id == account_id_value)); _append_audit(conn, user, "user_delete", row._mapping["username"]); return {"ok": True}

    @app.get("/api/settings")
    def get_settings(conn: Connection = Depends(db_dep), user: dict[str, Any] = Depends(auth_dep)):
        return _config(conn)

    @app.put("/api/settings")
    def put_settings(body: SettingsIn, user: dict[str, Any] = Depends(need("adm.settings")), conn: Connection = Depends(db_dep)):
        cfg = {**_config(conn), **body.settings}
        cfg["allowAI"] = bool(cfg.get("allowAI", True))
        cfg["thr"] = max(10, min(99, int(cfg.get("thr", 70))))
        conn.execute(settings.update().where(settings.c.key == "app").values(value=_json(cfg)))
        _append_audit(conn, user, "settings", "application settings changed; fields=" + ",".join(sorted(body.settings.keys())))
        return cfg

    @app.get("/api/document-folders")
    def document_folders_get(user: dict[str, Any] = Depends(need("dig.view")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT value FROM user_settings WHERE user_id=:uid AND key='document_folders'"), {"uid": user["id"]}).first()
        return _loads(row._mapping["value"], []) if row else []

    @app.put("/api/document-folders")
    def document_folders_put(body: dict[str, Any], user: dict[str, Any] = Depends(need("dig.edit")), conn: Connection = Depends(db_dep)):
        raw = body.get("folders", [])
        if not isinstance(raw, list) or len(raw) > 500 or any(not isinstance(x, str) for x in raw):
            raise HTTPException(422, "Folder list is invalid")
        folders = list(dict.fromkeys(" ".join(x.split())[:60] for x in raw if x.strip()))
        exists = conn.execute(text("SELECT 1 FROM user_settings WHERE user_id=:uid AND key='document_folders'"), {"uid": user["id"]}).first()
        value = _json(folders)
        if exists:
            conn.execute(user_settings.update().where(user_settings.c.user_id == user["id"]).where(user_settings.c.key == "document_folders").values(value=value))
        else:
            conn.execute(user_settings.insert().values(user_id=user["id"], key="document_folders", value=value))
        _append_audit(conn, user, "document_folders_update", f"count={len(folders)}")
        return folders

    @app.get("/api/audit")
    def get_audit(user: dict[str, Any] = Depends(need("adm.audit")), conn: Connection = Depends(db_dep), limit: int = 1000):
        rows = conn.execute(text("SELECT * FROM audit_log ORDER BY at DESC LIMIT :n"), {"n": max(1, min(limit, 5000))}).all()
        return [dict(r._mapping) for r in rows]

    @app.get("/api/audit/verify")
    def verify_audit(user: dict[str, Any] = Depends(need("adm.audit")), conn: Connection = Depends(db_dep)):
        result = _verify_audit_chain(conn)
        _append_audit(conn, user, "audit_chain_verified" if result["valid"] else "audit_chain_verification_failed", _json({k: v for k, v in result.items() if k != "last_hash"}))
        return result

    @app.post("/api/audit")
    def post_audit(body: dict[str, Any], user: dict[str, Any] = Depends(auth_dep), conn: Connection = Depends(db_dep)):
        event = str(body.get("event", ""))[:80]
        if event not in CLIENT_AUDIT_EVENTS or not event.startswith("client."):
            raise HTTPException(422, "Client audit event is not allowed")
        detail = str(body.get("detail", ""))[:500]
        if event in {"client.export", "client.zip"}:
            _check_bulk_export(conn, user, "client:" + event)
        _append_audit(conn, user, event, detail); return {"ok": True}

    @app.get("/api/templates")
    def get_templates(user: dict[str, Any] = Depends(auth_dep), conn: Connection = Depends(db_dep)):
        return [_loads(r._mapping["payload"], {}) for r in conn.execute(text("SELECT payload FROM templates ORDER BY id")).all()]

    @app.post("/api/fraud/check")
    def fraud_check(body: FraudCheckIn, user: dict[str, Any] = Depends(need("fraud.check")), conn: Connection = Depends(db_dep)):
        if body.domain not in {"document", "identity", "biometric", "cheque", "payment", "dms", "kyc", "icr"}:
            raise HTTPException(422, "Unsupported fraud domain")
        if len(body.link_values) > 20 or any(len(str(v)) > 500 for v in body.link_values.values()):
            raise HTTPException(422, "Link values exceed the configured limit")
        if os.getenv("LIPI_MOCK_PROVIDERS", "").lower() != "true" and (body.signals or body.model_scores or body.link_values):
            raise HTTPException(422, "Caller-supplied fraud signals are only accepted in mock-provider mode")
        try:
            signals = body.signals
            if app.state.fraud_signal_provider:
                signals = app.state.fraud_signal_provider.signals({"synthetic_signals": signals})
            return _record_fraud_check(conn, user, body.domain, signals, body.evidence_refs, body.model_scores, body.link_values, body.case_type)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.get("/api/fraud/rules")
    def fraud_rules_get(user: dict[str, Any] = Depends(need("fraud.rules")), conn: Connection = Depends(db_dep)):
        version, rules = _active_fraud_rules(conn)
        return {"version": version, "rules": rules}

    @app.put("/api/fraud/rules")
    def fraud_rules_put(body: FraudRulesIn, user: dict[str, Any] = Depends(need("fraud.rules")), conn: Connection = Depends(db_dep)):
        try: rules = validate_rules(body.rules)
        except ValueError as exc: raise HTTPException(422, str(exc)) from exc
        old_version, _old_rules = _active_fraud_rules(conn); version = old_version + 1
        conn.execute(fraud_rules.insert().values(id=str(uuid.uuid4()), version=version, rules_json=_json(rules), created_by=user["id"], created_at=_now()))
        _append_audit(conn, user, "fraud_rules_update", f"version={version}")
        return {"version": version, "rules": rules}

    @app.get("/api/fraud/alerts")
    def fraud_alert_list(user: dict[str, Any] = Depends(need("fraud.review")), conn: Connection = Depends(db_dep), status: str = "open", domain: str | None = None, limit: int = 200):
        if status not in {"open", "investigating", "closed", "all"}: raise HTTPException(422, "Unsupported alert status")
        clauses: list[str] = []; params: dict[str, Any] = {"n": max(1, min(limit, 1000))}
        if status != "all": clauses.append("status=:status"); params["status"] = status
        if domain: clauses.append("domain=:domain"); params["domain"] = domain
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = conn.execute(text("SELECT * FROM fraud_alerts" + where + " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,created_at DESC LIMIT :n"), params).all()
        return [_fraud_alert_public(dict(row._mapping)) for row in rows]

    @app.get("/api/fraud/alerts/{alert_id}")
    def fraud_alert_get(alert_id: str, user: dict[str, Any] = Depends(need("fraud.review")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT * FROM fraud_alerts WHERE id=:id"), {"id": alert_id}).first()
        if not row: raise HTTPException(404, "Fraud alert not found")
        alert = _fraud_alert_public(dict(row._mapping))
        check = conn.execute(text("SELECT * FROM fraud_checks WHERE id=:id"), {"id": row._mapping["check_id"]}).first()
        events = conn.execute(text("SELECT * FROM fraud_events WHERE alert_id=:id ORDER BY at"), {"id": alert_id}).all()
        _append_audit(conn, user, "fraud_alert_view", f"alert_id={alert_id}")
        check_public = {key: value for key, value in dict(check._mapping).items() if key != "link_hashes_json"} if check else None
        return {"alert": alert, "check": check_public, "events": [dict(x._mapping) for x in events]}

    @app.post("/api/fraud/alerts/{alert_id}/assign")
    def fraud_alert_assign(alert_id: str, body: dict[str, str], user: dict[str, Any] = Depends(need("fraud.review")), conn: Connection = Depends(db_dep)):
        assignee = str(body.get("assignee_id", ""))
        row = conn.execute(text("SELECT id,status FROM fraud_alerts WHERE id=:id"), {"id": alert_id}).first()
        account = conn.execute(text("SELECT id FROM accounts WHERE id=:id AND disabled=0"), {"id": assignee}).first()
        if not row: raise HTTPException(404, "Fraud alert not found")
        if not account: raise HTTPException(422, "Active assignee was not found")
        if row._mapping["status"] == "closed": raise HTTPException(409, "Closed alert cannot be assigned")
        conn.execute(fraud_alerts.update().where(fraud_alerts.c.id == alert_id).values(assigned_to=assignee, status="investigating", updated_at=_now()))
        conn.execute(fraud_events.insert().values(id=str(uuid.uuid4()), alert_id=alert_id, actor_id=user["id"], event="assigned", detail_json=_json({"assignee_id": assignee}), at=_now()))
        _append_audit(conn, user, "fraud_alert_assign", f"alert_id={alert_id}; assignee={assignee}")
        return {"id": alert_id, "assigned_to": assignee, "status": "investigating"}

    @app.post("/api/fraud/alerts/{alert_id}/disposition")
    def fraud_alert_disposition(alert_id: str, body: dict[str, str], request: Request, user: dict[str, Any] = Depends(need("fraud.review")), conn: Connection = Depends(db_dep)):
        disposition = body.get("disposition", ""); feedback = body.get("feedback_label", "").strip(); note = body.get("note", "").strip()
        if disposition not in {"confirmed", "false_positive", "inconclusive"} or not feedback or len(feedback) > 120 or len(note) > 1000:
            raise HTTPException(422, "Choose a disposition and a feedback label")
        row = conn.execute(text("SELECT * FROM fraud_alerts WHERE id=:id"), {"id": alert_id}).first()
        if not row: raise HTTPException(404, "Fraud alert not found")
        if row._mapping["created_by"] == user["id"]:
            _record_fraud_check(conn, user, "dms", {"maker_checker_attempt": True}, [alert_id], {}, {}, "maker_checker_attempt")
            request.state.persist_denial_audit = True
            raise HTTPException(403, "Alert maker cannot disposition their own alert")
        if row._mapping["status"] == "closed": raise HTTPException(409, "Alert is already closed")
        now = _now()
        conn.execute(fraud_alerts.update().where(fraud_alerts.c.id == alert_id).values(status="closed", disposition=disposition, feedback_label=feedback, disposition_by=user["id"], updated_at=now))
        detail = {"disposition": disposition, "feedback_label": feedback, "note": note[:1000], "check_id": row._mapping["check_id"]}
        conn.execute(fraud_events.insert().values(id=str(uuid.uuid4()), alert_id=alert_id, actor_id=user["id"], event="disposition", detail_json=_json(detail), at=now))
        _append_audit(conn, user, "fraud_alert_disposition", f"alert_id={alert_id}; disposition={disposition}; feedback={feedback}")
        return {"id": alert_id, "status": "closed", **detail, "reviewer_id": user["id"]}

    @app.get("/api/fraud/alerts/{alert_id}/links")
    def fraud_alert_links(alert_id: str, user: dict[str, Any] = Depends(need("fraud.review")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT * FROM fraud_alerts WHERE id=:id"), {"id": alert_id}).first()
        if not row: raise HTTPException(404, "Fraud alert not found")
        hashes = _loads(row._mapping["link_hashes_json"], {})
        matches = []
        if hashes:
            for candidate in conn.execute(text("SELECT id,domain,alert_type,status,created_at,link_hashes_json FROM fraud_alerts WHERE id<>:id ORDER BY created_at DESC LIMIT 500"), {"id": alert_id}).all():
                other = _loads(candidate._mapping["link_hashes_json"], {})
                shared = sorted(set(hashes) & {k for k, v in other.items() if hashes.get(k) == v})
                if shared: matches.append({"id": candidate._mapping["id"], "domain": candidate._mapping["domain"], "alert_type": candidate._mapping["alert_type"], "status": candidate._mapping["status"], "created_at": candidate._mapping["created_at"], "shared_keys": shared})
        _append_audit(conn, user, "fraud_link_analysis", f"alert_id={alert_id}; links={len(matches)}")
        return {"alert_id": alert_id, "links": matches}

    @app.get("/api/fraud/alerts/{alert_id}/evidence")
    def fraud_alert_evidence(alert_id: str, user: dict[str, Any] = Depends(need("fraud.review")), conn: Connection = Depends(db_dep)):
        data = fraud_alert_get(alert_id, user, conn)
        audit_rows = conn.execute(text("SELECT id,at,actor_id,event,detail FROM audit_log WHERE detail LIKE :needle ORDER BY at"), {"needle": f"%{alert_id}%"}).all()
        _check_bulk_export(conn, user, alert_id)
        _append_audit(conn, user, "fraud_evidence_export", f"alert_id={alert_id}")
        return {"format": "lipi-fraud-evidence-json-v1", **data, "audit": [dict(x._mapping) for x in audit_rows]}

    @app.get("/api/fraud/alerts/{alert_id}/evidence.pdf")
    def fraud_alert_evidence_pdf(alert_id: str, user: dict[str, Any] = Depends(need("fraud.review")), conn: Connection = Depends(db_dep)):
        data = fraud_alert_get(alert_id, user, conn)
        alert = data["alert"]
        lines = ["Mind DMS Fraud Evidence Pack", f"Alert: {alert_id}", f"Domain: {alert.get('domain')}", f"Type: {alert.get('alert_type')}",
                 f"Severity: {alert.get('severity')}", f"Decision: {alert.get('decision')}", f"Score: {alert.get('score')}",
                 f"Status: {alert.get('status')}", "Reasons:"]
        lines.extend(f"- {reason.get('en', '')}" for reason in alert.get("reasons", []))
        lines.extend(["Evidence refs:", *[f"- {ref}" for ref in alert.get("evidence_refs", [])]])
        lines.append("This internal evidence report does not represent independent laboratory evaluation.")
        _check_bulk_export(conn, user, alert_id)
        _append_audit(conn, user, "fraud_evidence_export", f"alert_id={alert_id}; format=pdf")
        return Response(_simple_pdf(lines), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="fraud-{alert_id}.pdf"'})

    @app.get("/api/fraud/stats")
    def fraud_stats(user: dict[str, Any] = Depends(need("fraud.view")), conn: Connection = Depends(db_dep)):
        rows = conn.execute(text("SELECT domain,alert_type,severity,status,disposition,created_at,updated_at,reasons_json FROM fraud_alerts")).all()
        by_type: dict[str, int] = {}; by_domain: dict[str, int] = {}; by_severity: dict[str, int] = {}; reasons: dict[str, int] = {}; resolved: list[dict[str, Any]] = []
        for result in rows:
            item = result._mapping; by_type[item["alert_type"]] = by_type.get(item["alert_type"], 0) + 1; by_domain[item["domain"]] = by_domain.get(item["domain"], 0) + 1; by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
            if item["disposition"]: resolved.append(dict(item))
            for reason in _loads(item["reasons_json"], []): reasons[reason.get("signal", "unknown")] = reasons.get(reason.get("signal", "unknown"), 0) + 1
        fp_rate = sum(1 for x in resolved if x["disposition"] == "false_positive") / len(resolved) if resolved else None
        confirmed_rate = sum(1 for x in resolved if x["disposition"] == "confirmed") / len(resolved) if resolved else None
        tat = sum(max(0, x["updated_at"] - x["created_at"]) for x in resolved) / len(resolved) if resolved else None
        return {"total_alerts": len(rows), "open": sum(1 for x in rows if x._mapping["status"] != "closed"), "by_type": by_type, "by_domain": by_domain, "by_severity": by_severity, "false_positive_rate": fp_rate, "confirmed_fraud_rate": confirmed_rate, "average_tat_seconds": tat, "top_reasons": sorted(reasons.items(), key=lambda x: (-x[1], x[0]))[:10]}

    @app.post("/api/recognize")
    async def recognize(body: RecognitionIn, request: Request, user: dict[str, Any] = Depends(need("dig.view")), conn: Connection = Depends(db_dep)):
        cfg = _config(conn)
        if not cfg.get("allowAI"): raise HTTPException(403, "Mind AI is disabled by an administrator")
        if body.mode not in {"ocr", "icr", "form"} or body.lang not in {"ben", "eng", "ben+eng"}: raise HTTPException(422, "Unsupported mode or language")
        try: image_bytes(body.image)
        except ValueError as exc: raise HTTPException(413 if "limit" in str(exc) else 422, str(exc))
        now = _now(); key = "recognize:" + user["id"]; hits = request.app.state.rate.setdefault(key, []); hits[:] = [t for t in hits if now - t < 60]
        if len(hits) >= int(os.getenv("RECOGNIZE_RATE_PER_MINUTE", "20")): raise HTTPException(429, "Recognition rate limit reached")
        hits.append(now)
        template = None
        if body.mode == "form":
            row = conn.execute(text("SELECT payload FROM templates WHERE id=:id"), {"id": body.template_id}).first()
            if not row: raise HTTPException(422, "Choose a supported form template")
            template = _loads(row._mapping["payload"], {})
        try:
            raw, usage = await request.app.state.recognizer.recognize(body.image, body.mode, body.lang, template)
            result = _strict_recognition(body.mode, raw, template)
        except RuntimeError as exc:
            raise HTTPException(503, str(exc))
        except Exception as exc:
            logger.warning("recognition_response_invalid mode=%s user_id=%s", body.mode, user["id"])
            raise HTTPException(502, "Recognition response failed schema validation") from exc
        model = ai_model_name() if ai_configured() else "mock"
        input_price = os.getenv("OPENAI_INPUT_COST_PER_1M"); output_price = os.getenv("OPENAI_OUTPUT_COST_PER_1M")
        cost = None
        if input_price is not None and output_price is not None:
            cost = str((Decimal(int(usage.get("input_tokens", 0))) * Decimal(input_price) + Decimal(int(usage.get("output_tokens", 0))) * Decimal(output_price)) / Decimal(1_000_000))
        rid = str(uuid.uuid4())
        conn.execute(recognition_usage.insert().values(id=rid, at=now, user_id=user["id"], mode=body.mode, model=model, input_tokens=int(usage.get("input_tokens", 0)), output_tokens=int(usage.get("output_tokens", 0)), estimated_cost_usd=cost))
        pending = []
        if body.mode == "form":
            for field in result["fields"]:
                if field["confidence"] < int(cfg.get("thr", 70)) and "low_confidence" not in field["flags"]: field["flags"].append("low_confidence")
                if field["flags"]:
                    review_id = str(uuid.uuid4()); pending.append(review_id); field["review_id"] = review_id
                    conn.execute(review_items.insert().values(id=review_id, recognition_id=rid, user_id=user["id"], field_key=field["key"], label=field["label"], value=_seal_json(field["value"], b"review-value:"+review_id.encode()), raw_text=_seal_json(field["raw_text"], b"review-raw:"+review_id.encode()), confidence=str(field["confidence"]), flags=_json(field["flags"]), zone=_json(field["zone"]) if field["zone"] else None, status="open", corrected_value=None, reviewer_id=None, created_at=now, updated_at=now))
        elif body.mode == "icr":
            for i, line in enumerate(result["lines"]):
                if line["confidence"] < int(cfg.get("thr", 70)):
                    review_id = str(uuid.uuid4()); pending.append(review_id); line["review_id"] = review_id
                    conn.execute(review_items.insert().values(id=review_id, recognition_id=rid, user_id=user["id"], field_key=f"line-{i+1}", label=f"Line {i+1}", value=_seal_json(line["text"], b"review-value:"+review_id.encode()), raw_text=_seal_json(line["text"], b"review-raw:"+review_id.encode()), confidence=str(line["confidence"]), flags=_json(["low_confidence"]), zone=None, status="open", corrected_value=None, reviewer_id=None, created_at=now, updated_at=now))
        fraud = None
        if body.mode == "form":
            fields = {f["key"]: f for f in result["fields"]}
            flags = {flag for f in fields.values() for flag in f.get("flags", [])}
            signals = {"amount_mismatch": "amount_mismatch" in flags}
            if body.template_id == "cheque":
                signals.update({"stale_cheque": "stale_date" in flags, "postdated_cheque": "post_dated" in flags,
                                "signature_absent": fields.get("signature_present", {}).get("value", "").strip().lower() in {"false", "no", "না", "absent"}})
            fraud = _record_fraud_check(conn, user, "cheque" if body.template_id == "cheque" else "icr", signals,
                                        [rid], {}, {**{k: fields.get(k, {}).get("value", "") for k in ("nid", "mobile", "account_no")},
                                                    **({"cheque_serial": fields.get("cheque_serial", {}).get("value", ""), "account": fields.get("account_no", {}).get("value", ""), "amount": fields.get("amount_figures", {}).get("value", "")} if body.template_id == "cheque" else {})})
            result["fraud"] = fraud
        _append_audit(conn, user, "recognize", f"mode={body.mode}; review_fields={len(pending)}")
        return {**result, "recognition_id": rid, "review_ids": pending, "usage": {"input_tokens": int(usage.get("input_tokens", 0)), "output_tokens": int(usage.get("output_tokens", 0)), "estimated_cost_usd": cost}}

    @app.get("/api/reviews")
    def reviews(user: dict[str, Any] = Depends(need("dig.view")), conn: Connection = Depends(db_dep), status: str = "open"):
        query = "SELECT * FROM review_items WHERE status=:status"; params: dict[str, Any] = {"status": status}
        if not _perm(conn, user, "dig.all"): query += " AND user_id=:uid"; params["uid"] = user["id"]
        rows = conn.execute(text(query + " ORDER BY created_at"), params).all()
        output = []
        for r in rows:
            item = dict(r._mapping)
            try:
                item["value"] = _open_json(item["value"], b"review-value:"+item["id"].encode())
                item["raw_text"] = _open_json(item["raw_text"], b"review-raw:"+item["id"].encode())
                if item["corrected_value"]: item["corrected_value"] = _open_json(item["corrected_value"], b"review-corrected:"+item["id"].encode())
            except Exception as exc: raise HTTPException(503, "Review record encryption key is unavailable") from exc
            output.append({**item, "flags": _loads(item["flags"], []), "zone": _loads(item["zone"], None)})
        return output

    @app.post("/api/reviews/{review_id}/correction")
    def correct_review(review_id: str, body: CorrectionIn, user: dict[str, Any] = Depends(need("dig.edit")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT * FROM review_items WHERE id=:id"), {"id": review_id}).first()
        if not row: raise HTTPException(404, "Review item not found")
        item = dict(row._mapping)
        if item["user_id"] != user["id"] and not _perm(conn, user, "dig.all"): raise HTTPException(404, "Review item not found")
        conn.execute(review_items.update().where(review_items.c.id == review_id).values(corrected_value=_seal_json(body.corrected_value, b"review-corrected:"+review_id.encode()), status="corrected", reviewer_id=user["id"], updated_at=_now()))
        _append_audit(conn, user, "field_correction", f"{item['field_key']} review_id={review_id}")
        return {"id": review_id, "status": "corrected", "reviewer_id": user["id"]}

    @app.get("/api/employees")
    def employees_list(user: dict[str, Any] = Depends(need("emp.view")), conn: Connection = Depends(db_dep)):
        out = []
        for row in conn.execute(text("SELECT id,payload FROM employees ORDER BY updated_at DESC")).all():
            try: out.append(_open_json(row._mapping["payload"], b"employee:" + row._mapping["id"].encode()))
            except Exception as exc: raise HTTPException(503, "Employee record encryption key is unavailable") from exc
        return out

    @app.get("/api/employees/{employee_id}")
    def employee_get(employee_id: str, user: dict[str, Any] = Depends(need("emp.view")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT payload FROM employees WHERE id=:id"), {"id": employee_id}).first()
        if not row: raise HTTPException(404, "Employee not found")
        try: return _open_json(row._mapping["payload"], b"employee:" + employee_id.encode())
        except Exception as exc: raise HTTPException(503, "Employee record encryption key is unavailable") from exc

    @app.put("/api/employees/{employee_id}")
    def employee_put(employee_id: str, body: dict[str, Any], user: dict[str, Any] = Depends(need("emp.edit")), conn: Connection = Depends(db_dep)):
        if body.get("id") not in (None, employee_id): raise HTTPException(422, "Employee id mismatch")
        value = {**body, "id": employee_id}
        exists = conn.execute(text("SELECT id FROM employees WHERE id=:id"), {"id": employee_id}).first()
        try: encrypted = _seal_json(value, b"employee:" + employee_id.encode())
        except RuntimeError as exc: raise HTTPException(503, str(exc))
        if exists: conn.execute(employees.update().where(employees.c.id == employee_id).values(payload=encrypted, updated_at=_now()))
        else: conn.execute(employees.insert().values(id=employee_id, payload=encrypted, updated_at=_now()))
        _append_audit(conn, user, "employee_save", employee_id)
        return value

    @app.post("/api/employees/bulk")
    def employees_bulk(body: list[dict[str, Any]], user: dict[str, Any] = Depends(need("emp.import")), conn: Connection = Depends(db_dep)):
        if len(body) > 1000: raise HTTPException(413, "Import is limited to 1,000 employees per request")
        for item in body:
            employee_id = str(item.get("id") or uuid.uuid4())
            value = {**item, "id": employee_id}
            exists = conn.execute(text("SELECT id FROM employees WHERE id=:id"), {"id": employee_id}).first()
            try: encrypted = _seal_json(value, b"employee:" + employee_id.encode())
            except RuntimeError as exc: raise HTTPException(503, str(exc))
            if exists: conn.execute(employees.update().where(employees.c.id == employee_id).values(payload=encrypted, updated_at=_now()))
            else: conn.execute(employees.insert().values(id=employee_id, payload=encrypted, updated_at=_now()))
        _append_audit(conn, user, "employee_import", f"count={len(body)}")
        return {"saved": len(body)}

    @app.delete("/api/employees/{employee_id}")
    def employee_delete(employee_id: str, user: dict[str, Any] = Depends(need("emp.delete")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT id FROM employees WHERE id=:id"), {"id": employee_id}).first()
        if not row: raise HTTPException(404, "Employee not found")
        files = conn.execute(text("SELECT storage_key FROM employee_files WHERE emp_id=:id"), {"id": employee_id}).all()
        for f in files: app.state.blobs.delete(f._mapping["storage_key"])
        conn.execute(text("DELETE FROM employee_files WHERE emp_id=:id"), {"id": employee_id}); conn.execute(employees.delete().where(employees.c.id == employee_id))
        _append_audit(conn, user, "employee_delete", employee_id); return {"ok": True}

    @app.get("/api/employees/{employee_id}/files")
    def employee_files_list(employee_id: str, user: dict[str, Any] = Depends(need("docs.view")), conn: Connection = Depends(db_dep)):
        _require(conn, user, "emp.view")
        out = []
        for row in conn.execute(text("SELECT id,metadata_json FROM employee_files WHERE emp_id=:id ORDER BY id"), {"id": employee_id}).all():
            try: out.append(_open_json(row._mapping["metadata_json"], b"employee-file-meta:" + row._mapping["id"].encode()))
            except Exception as exc: raise HTTPException(503, "Employee file metadata encryption key is unavailable") from exc
        return out

    @app.post("/api/employees/{employee_id}/files")
    async def employee_file_upload(employee_id: str, file: UploadFile = File(...), category: str = "Other", user: dict[str, Any] = Depends(need("docs.upload")), conn: Connection = Depends(db_dep)):
        _require(conn, user, "emp.edit")
        if not conn.execute(text("SELECT id FROM employees WHERE id=:id"), {"id": employee_id}).first(): raise HTTPException(404, "Employee not found")
        data = await file.read(25 * 1024 * 1024 + 1)
        if len(data) > 25 * 1024 * 1024: raise HTTPException(413, "Employee files are limited to 25 MB")
        fid = str(uuid.uuid4()); key = f"employees/{employee_id}/{fid}"; kind = file.content_type or "application/octet-stream"
        try: stored = _encrypt_data(data, b"employee-file:" + fid.encode())
        except RuntimeError as exc: raise HTTPException(503, str(exc))
        app.state.blobs.put(key, stored, "application/octet-stream")
        meta = {"id": fid, "empId": employee_id, "name": (file.filename or "file")[:240], "type": kind, "size": len(data), "cat": category[:80], "at": _now() * 1000, "by": user["name"]}
        conn.execute(employee_files.insert().values(id=fid, emp_id=employee_id, metadata_json=_seal_json(meta, b"employee-file-meta:" + fid.encode()), storage_key=key)); _append_audit(conn, user, "employee_file_upload", f"employee={employee_id}; file_id={fid}")
        return meta

    @app.get("/api/employees/{employee_id}/files/{file_id}/blob")
    def employee_file_blob(employee_id: str, file_id: str, user: dict[str, Any] = Depends(need("docs.download")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT storage_key,metadata_json FROM employee_files WHERE id=:id AND emp_id=:emp"), {"id": file_id, "emp": employee_id}).first()
        if not row: raise HTTPException(404, "File not found")
        try: meta = _open_json(row._mapping["metadata_json"], b"employee-file-meta:" + file_id.encode())
        except Exception as exc: raise HTTPException(503, "Employee file metadata encryption key is unavailable") from exc
        data = app.state.blobs.get(row._mapping["storage_key"])
        if data is None: raise HTTPException(404, "File content not found")
        try: data = _decrypt_data(data, b"employee-file:" + file_id.encode())
        except Exception as exc: raise HTTPException(503, "Employee file encryption key is unavailable") from exc
        _check_bulk_export(conn, user, file_id)
        _append_audit(conn, user, "employee_file_download", f"file_id={file_id}")
        return Response(data, media_type=meta.get("type", "application/octet-stream"), headers={"Content-Disposition": f"attachment; filename*=UTF-8''{__import__('urllib.parse').parse.quote(meta.get('name', 'file'))}"})

    @app.delete("/api/employees/{employee_id}/files/{file_id}")
    def employee_file_delete(employee_id: str, file_id: str, user: dict[str, Any] = Depends(need("docs.delete")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT storage_key FROM employee_files WHERE id=:id AND emp_id=:emp"), {"id": file_id, "emp": employee_id}).first()
        if not row: raise HTTPException(404, "File not found")
        app.state.blobs.delete(row._mapping["storage_key"]); conn.execute(employee_files.delete().where(employee_files.c.id == file_id)); _append_audit(conn, user, "employee_file_delete", f"file_id={file_id}"); return {"ok": True}

    @app.get("/api/employee-files")
    def employee_files_all(user: dict[str, Any] = Depends(need("docs.view")), conn: Connection = Depends(db_dep)):
        _require(conn, user, "emp.view")
        out = []
        for row in conn.execute(text("SELECT id,metadata_json FROM employee_files ORDER BY id")).all():
            try: out.append(_open_json(row._mapping["metadata_json"], b"employee-file-meta:" + row._mapping["id"].encode()))
            except Exception as exc: raise HTTPException(503, "Employee file metadata encryption key is unavailable") from exc
        return out

    @app.delete("/api/employee-files/{file_id}")
    def employee_file_delete_by_id(file_id: str, user: dict[str, Any] = Depends(need("docs.delete")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT storage_key FROM employee_files WHERE id=:id"), {"id": file_id}).first()
        if not row: raise HTTPException(404, "File not found")
        app.state.blobs.delete(row._mapping["storage_key"])
        conn.execute(employee_files.delete().where(employee_files.c.id == file_id))
        _append_audit(conn, user, "employee_file_delete", f"file_id={file_id}")
        return {"ok": True}

    @app.put("/api/employees/{employee_id}/photo")
    async def employee_photo_put(employee_id: str, file: UploadFile = File(...), user: dict[str, Any] = Depends(need("docs.upload")), conn: Connection = Depends(db_dep)):
        _require(conn, user, "emp.edit")
        if not conn.execute(text("SELECT id FROM employees WHERE id=:id"), {"id": employee_id}).first(): raise HTTPException(404, "Employee not found")
        data = await file.read(10 * 1024 * 1024 + 1)
        if len(data) > 10 * 1024 * 1024: raise HTTPException(413, "Photo exceeds 10 MB")
        file_id = "photo-" + employee_id; key = f"employees/{employee_id}/{file_id}"
        try: encrypted = _encrypt_data(data, b"employee-file:" + file_id.encode())
        except RuntimeError as exc: raise HTTPException(503, str(exc))
        meta = {"id": file_id, "empId": employee_id, "name": file.filename or "employee-photo.jpg", "type": file.content_type or "image/jpeg", "size": len(data), "cat": "Photo", "at": _now()*1000, "by": user["name"]}
        app.state.blobs.put(key, encrypted, "application/octet-stream")
        sealed = _seal_json(meta, b"employee-file-meta:" + file_id.encode())
        existing = conn.execute(text("SELECT id FROM employee_files WHERE id=:id"), {"id": file_id}).first()
        if existing: conn.execute(employee_files.update().where(employee_files.c.id == file_id).values(metadata_json=sealed, storage_key=key))
        else: conn.execute(employee_files.insert().values(id=file_id, emp_id=employee_id, metadata_json=sealed, storage_key=key))
        _append_audit(conn, user, "employee_photo_save", f"employee_id={employee_id}")
        return meta

    @app.get("/api/employees/{employee_id}/photo")
    def employee_photo_get(employee_id: str, user: dict[str, Any] = Depends(need("docs.download")), conn: Connection = Depends(db_dep)):
        file_id = "photo-" + employee_id
        row = conn.execute(text("SELECT storage_key,metadata_json FROM employee_files WHERE id=:id AND emp_id=:emp"), {"id": file_id, "emp": employee_id}).first()
        if not row: raise HTTPException(404, "Employee photo not found")
        try: meta = _open_json(row._mapping["metadata_json"], b"employee-file-meta:" + file_id.encode()); raw = _decrypt_data(app.state.blobs.get(row._mapping["storage_key"]) or b"", b"employee-file:" + file_id.encode())
        except Exception as exc: raise HTTPException(503, "Employee photo encryption key is unavailable") from exc
        _check_bulk_export(conn, user, file_id)
        _append_audit(conn, user, "employee_photo_view", f"employee_id={employee_id}")
        return Response(raw, media_type=meta.get("type", "image/jpeg"))

    @app.delete("/api/employees/{employee_id}/photo")
    def employee_photo_delete(employee_id: str, user: dict[str, Any] = Depends(need("docs.delete")), conn: Connection = Depends(db_dep)):
        file_id = "photo-" + employee_id
        row = conn.execute(text("SELECT storage_key FROM employee_files WHERE id=:id AND emp_id=:emp"), {"id": file_id, "emp": employee_id}).first()
        if row:
            app.state.blobs.delete(row._mapping["storage_key"]); conn.execute(employee_files.delete().where(employee_files.c.id == file_id))
        _append_audit(conn, user, "employee_photo_delete", f"employee_id={employee_id}")
        return {"ok": True}

    @app.get("/api/documents")
    def documents_list(user: dict[str, Any] = Depends(need("dig.view")), conn: Connection = Depends(db_dep)):
        if _perm(conn, user, "dig.all"):
            rows = conn.execute(text("SELECT * FROM documents ORDER BY id DESC")).all()
        else:
            rows = conn.execute(text("SELECT * FROM documents WHERE owner_id=:uid ORDER BY id DESC"), {"uid": user["id"]}).all()
        out = []
        for row in rows:
            try: payload = _open_json(row._mapping["payload"], b"document:" + row._mapping["id"].encode())
            except Exception as exc: raise HTTPException(503, "Document record encryption key is unavailable") from exc
            out.append({**payload, "id": row._mapping["id"], "uid": row._mapping["owner_id"], "local": False, "limg": bool(row._mapping["storage_key"])})
        return out

    @app.put("/api/documents/{document_id}")
    def document_put(document_id: str, body: dict[str, Any], user: dict[str, Any] = Depends(need("dig.edit")), conn: Connection = Depends(db_dep)):
        old = conn.execute(text("SELECT owner_id,payload FROM documents WHERE id=:id"), {"id": document_id}).first()
        if old and old._mapping["owner_id"] != user["id"] and not _perm(conn, user, "dig.all"): raise HTTPException(404, "Document not found")
        try: current = _open_json(old._mapping["payload"], b"document:" + document_id.encode()) if old else {}
        except Exception as exc: raise HTTPException(503, "Document record encryption key is unavailable") from exc
        if current.get("legal_hold") and body.get("deleted"): raise HTTPException(409, "Document is on legal hold")
        owner = old._mapping["owner_id"] if old else user["id"]
        payload = {**body, "uid": owner, "acct": user["email"], "acctName": user["name"], "updated": _now() * 1000, "editedBy": user["name"]}
        try: encrypted = _seal_json(payload, b"document:" + document_id.encode())
        except RuntimeError as exc: raise HTTPException(503, str(exc))
        if old: conn.execute(documents.update().where(documents.c.id == document_id).values(payload=encrypted))
        else: conn.execute(documents.insert().values(id=document_id, owner_id=owner, payload=encrypted, storage_key=None, created_at=_now()))
        _append_audit(conn, user, "document_save", f"document_id={document_id}"); return {**payload, "id": document_id, "uid": owner}

    @app.post("/api/documents/{document_id}/blob")
    async def document_blob_upload(document_id: str, file: UploadFile = File(...), user: dict[str, Any] = Depends(need("dig.edit")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT owner_id,storage_key FROM documents WHERE id=:id"), {"id": document_id}).first()
        if not row or (row._mapping["owner_id"] != user["id"] and not _perm(conn, user, "dig.all")): raise HTTPException(404, "Document not found")
        data = await file.read(25 * 1024 * 1024 + 1)
        if len(data) > 25 * 1024 * 1024: raise HTTPException(413, "Document image exceeds 25 MB")
        key = f"documents/{document_id}/{uuid.uuid4()}"
        try: stored = _encrypt_data(data, b"document-blob:" + document_id.encode())
        except RuntimeError as exc: raise HTTPException(503, str(exc))
        app.state.blobs.put(key, stored, "application/octet-stream")
        old_key = row._mapping["storage_key"]
        conn.execute(documents.update().where(documents.c.id == document_id).values(storage_key=key))
        if old_key: app.state.blobs.delete(old_key)
        _append_audit(conn, user, "document_blob_save", f"document_id={document_id}"); return {"ok": True}

    @app.get("/api/documents/{document_id}/blob")
    def document_blob_get(document_id: str, user: dict[str, Any] = Depends(need("dig.view")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT owner_id,storage_key,payload FROM documents WHERE id=:id"), {"id": document_id}).first()
        if not row or (row._mapping["owner_id"] != user["id"] and not _perm(conn, user, "dig.all")): raise HTTPException(404, "Document not found")
        data = app.state.blobs.get(row._mapping["storage_key"]) if row._mapping["storage_key"] else None
        if data is None: raise HTTPException(404, "Document image not found")
        try: data = _decrypt_data(data, b"document-blob:" + document_id.encode())
        except Exception as exc: raise HTTPException(503, "Document image encryption key is unavailable") from exc
        _check_bulk_export(conn, user, document_id)
        _append_audit(conn, user, "document_blob_view", f"document_id={document_id}")
        try: payload = _open_json(row._mapping["payload"], b"document:" + document_id.encode())
        except Exception as exc: raise HTTPException(503, "Document record encryption key is unavailable") from exc
        return Response(data, media_type=payload.get("image_type", "image/jpeg"))

    @app.delete("/api/documents/{document_id}")
    def document_delete(document_id: str, user: dict[str, Any] = Depends(need("dig.delete")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT owner_id,storage_key,payload FROM documents WHERE id=:id"), {"id": document_id}).first()
        if not row: raise HTTPException(404, "Document not found")
        if row._mapping["owner_id"] != user["id"] and not _perm(conn, user, "dig.all"): raise HTTPException(404, "Document not found")
        payload = _open_json(row._mapping["payload"], b"document:" + document_id.encode())
        if payload.get("legal_hold"): raise HTTPException(409, "Document is on legal hold")
        if row._mapping["storage_key"]: app.state.blobs.delete(row._mapping["storage_key"])
        conn.execute(documents.delete().where(documents.c.id == document_id)); _append_audit(conn, user, "document_delete", f"document_id={document_id}"); return {"ok": True}

    @app.post("/api/backup/export")
    def backup_export(body: dict[str, str], user: dict[str, Any] = Depends(need("adm.users")), conn: Connection = Depends(db_dep)):
        passphrase = body.get("passphrase", "")
        if len(passphrase) < 12: raise HTTPException(422, "Use a backup passphrase with at least 12 characters")
        _check_bulk_export(conn, user, "backup_export")
        def rows(table: str) -> list[dict[str, Any]]: return [dict(x._mapping) for x in conn.execute(text(f"SELECT * FROM {table}" )).all()]
        backup_tables = ("employees", "documents", "employee_files", "accounts", "user_settings", "settings", "wallet_items", "wallet_shares", "kyc_sessions", "kyc_steps", "kyc_decisions", "kyc_challenges", "fraud_rules", "fraud_checks", "fraud_alerts", "fraud_events", "audit_log", "audit_chain_state", "auth_rate_limits", "refresh_tokens", "auth_token_families", "revoked_access_tokens")
        bundle = {"format": "lipi-encrypted-backup-v2", "created_at": _now(), **{table: rows(table) for table in backup_tables}, "blobs": {}}
        keys = [x["storage_key"] for x in bundle["employee_files"]] + [x["storage_key"] for x in bundle["documents"] if x.get("storage_key")]
        for key in keys:
            data = app.state.blobs.get(key)
            if data is not None: bundle["blobs"][key] = base64.b64encode(data).decode("ascii")
        salt = secrets.token_bytes(16); nonce = secrets.token_bytes(12)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
        key = kdf.derive(passphrase.encode()); cipher = AESGCM(key).encrypt(nonce, _json(bundle).encode(), b"lipi-backup-v1")
        _append_audit(conn, user, "backup_export", f"employees={len(bundle['employees'])}; documents={len(bundle['documents'])}; accounts={len(bundle['accounts'])}")
        return Response(b"LIPIBKP1" + salt + nonce + cipher, media_type="application/octet-stream", headers={"Content-Disposition": "attachment; filename=lipi-backup.enc"})

    @app.post("/api/backup/restore")
    async def backup_restore(file: UploadFile = File(...), passphrase: str = "", user: dict[str, Any] = Depends(need("adm.users")), conn: Connection = Depends(db_dep)):
        if len(passphrase) < 12: raise HTTPException(422, "Backup passphrase is required")
        payload = await file.read(500 * 1024 * 1024)
        if not payload.startswith(b"LIPIBKP1") or len(payload) < 36: raise HTTPException(422, "Unsupported backup file")
        try:
            salt, nonce, cipher = payload[8:24], payload[24:36], payload[36:]
            key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000).derive(passphrase.encode())
            bundle = json.loads(AESGCM(key).decrypt(nonce, cipher, b"lipi-backup-v1"))
        except Exception as exc: raise HTTPException(422, "Backup could not be decrypted") from exc
        if bundle.get("format") not in {"lipi-encrypted-backup-v1", "lipi-encrypted-backup-v2"} or not all(isinstance(bundle.get(k), list) for k in ("employees", "documents", "employee_files", "accounts")): raise HTTPException(422, "Backup contents are invalid")
        tables = ("fraud_events", "fraud_alerts", "fraud_checks", "fraud_rules", "kyc_challenges", "kyc_decisions", "kyc_steps", "kyc_sessions", "wallet_shares", "wallet_items", "employee_files", "documents", "employees", "user_settings", "accounts", "settings", "auth_rate_limits", "refresh_tokens", "auth_token_families", "revoked_access_tokens")
        for table in tables:
            if table in bundle:
                conn.execute(text(f"DELETE FROM {table}"))
        table_objects = {"accounts": accounts, "employees": employees, "documents": documents, "employee_files": employee_files, "user_settings": user_settings, "settings": settings, "wallet_items": wallet_items, "wallet_shares": wallet_shares, "kyc_sessions": kyc_sessions, "kyc_steps": kyc_steps, "kyc_decisions": kyc_decisions, "kyc_challenges": kyc_challenges, "fraud_rules": fraud_rules, "fraud_checks": fraud_checks, "fraud_alerts": fraud_alerts, "fraud_events": fraud_events, "auth_rate_limits": auth_rate_limits, "refresh_tokens": refresh_tokens, "auth_token_families": auth_token_families, "revoked_access_tokens": revoked_access_tokens}
        for table in tables:
            if table in bundle:
                for item in bundle[table]: conn.execute(table_objects[table].insert().values(**item))
        imported_audit_entries = _merge_backup_audit(conn, bundle)
        for key_name, encoded in bundle.get("blobs", {}).items(): app.state.blobs.put(key_name, base64.b64decode(encoded), "application/octet-stream")
        _append_audit(conn, user, "backup_restore", f"employees={len(bundle['employees'])}; documents={len(bundle['documents'])}; accounts={len(bundle['accounts'])}")
        return {"employees": len(bundle["employees"]), "documents": len(bundle["documents"]), "accounts": len(bundle["accounts"]), "employee_files": len(bundle["employee_files"]), "wallet_items": len(bundle.get("wallet_items", [])), "kyc_sessions": len(bundle.get("kyc_sessions", [])), "fraud_alerts": len(bundle.get("fraud_alerts", [])), "audit_entries_imported": imported_audit_entries, "refresh_tokens": len(bundle.get("refresh_tokens", [])), "auth_rate_limits": len(bundle.get("auth_rate_limits", []))}

    @app.post("/api/wallet")
    def wallet_create(body: WalletIn, user: dict[str, Any] = Depends(need("wallet.manage")), conn: Connection = Depends(db_dep)):
        if not body.consent: raise HTTPException(422, "Explicit consent is required")
        if not body.nid_ref_masked.strip().endswith(tuple("0123456789")): raise HTTPException(422, "Provide a masked identity reference")
        credential = {"name": body.name, "nid_ref_masked": body.nid_ref_masked, "verification_level": body.verification_level, "expires_at": body.expires_at, "issuer": body.issuer, "purpose": body.purpose, "photo_ref": body.photo_ref, "consented_at": _now(), "consent": True}
        try: encrypted = _encrypt_data(_json(credential).encode(), b"wallet:" + user["id"].encode())
        except RuntimeError as exc: raise HTTPException(503, str(exc))
        wid = str(uuid.uuid4()); conn.execute(wallet_items.insert().values(id=wid, owner_id=user["id"], encrypted_payload=base64.b64encode(encrypted).decode(), expires_at=body.expires_at, revoked_at=None, created_at=_now()))
        _append_audit(conn, user, "wallet_issue", f"wallet_id={wid}; consent=true")
        return {"id": wid, "expires_at": body.expires_at, "verification_level": body.verification_level, "status": "active"}

    @app.get("/api/wallet")
    def wallet_list(user: dict[str, Any] = Depends(need("wallet.view")), conn: Connection = Depends(db_dep)):
        rows = conn.execute(text("SELECT * FROM wallet_items WHERE owner_id=:uid ORDER BY created_at DESC"), {"uid": user["id"]}).all(); out = []
        for row in rows:
            item = dict(row._mapping)
            try: credential = json.loads(_decrypt_data(base64.b64decode(item["encrypted_payload"]), b"wallet:" + user["id"].encode()))
            except Exception: credential = {"error": "credential unavailable"}
            out.append({"id": item["id"], "status": "revoked" if item["revoked_at"] else "expired" if item["expires_at"] <= _now() else "active", "credential": credential, "created_at": item["created_at"]})
        _append_audit(conn, user, "wallet_list_view", f"count={len(out)}")
        return out

    @app.post("/api/wallet/{wallet_id}/share")
    def wallet_share(wallet_id: str, body: dict[str, Any], user: dict[str, Any] = Depends(need("wallet.manage")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT * FROM wallet_items WHERE id=:id AND owner_id=:uid"), {"id": wallet_id, "uid": user["id"]}).first()
        if not row or row._mapping["revoked_at"]: raise HTTPException(404, "Wallet credential unavailable")
        if not body.get("consent"): raise HTTPException(422, "Recipient sharing consent is required")
        password = str(body.get("password", "")); expiry = int(body.get("expires_at", 0))
        if len(password) < 8 or expiry <= _now() or expiry > _now() + 30 * 86400: raise HTTPException(422, "Use a password and an expiry within 30 days")
        raw_token = secrets.token_urlsafe(32); salt, digest, iters = hash_password(password); sid = str(uuid.uuid4())
        conn.execute(wallet_shares.insert().values(id=sid, wallet_id=wallet_id, token_hash=hashlib.sha256(raw_token.encode()).hexdigest(), pw_salt=salt, pw_hash=digest, iterations=iters, expires_at=expiry, revoked_at=None, created_at=_now()))
        _append_audit(conn, user, "wallet_share_create", f"wallet_id={wallet_id}; share_id={sid}")
        return {"share_token": raw_token, "expires_at": expiry}

    @app.post("/api/wallet/share/{share_token}")
    def wallet_share_read(share_token: str, body: dict[str, str], conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT s.*,w.owner_id,w.encrypted_payload,w.expires_at AS wallet_exp,w.revoked_at AS wallet_revoked FROM wallet_shares s JOIN wallet_items w ON w.id=s.wallet_id WHERE s.token_hash=:hash"), {"hash": hashlib.sha256(share_token.encode()).hexdigest()}).first()
        if not row or row._mapping["revoked_at"] or row._mapping["expires_at"] <= _now() or row._mapping["wallet_revoked"] or row._mapping["wallet_exp"] <= _now(): raise HTTPException(404, "Share unavailable")
        if not verify_password(body.get("password", ""), row._mapping["pw_salt"], row._mapping["pw_hash"], row._mapping["iterations"]): raise HTTPException(401, "Password incorrect")
        try: credential = json.loads(_decrypt_data(base64.b64decode(row._mapping["encrypted_payload"]), b"wallet:" + row._mapping["owner_id"].encode()))
        except Exception: raise HTTPException(503, "Wallet credential unavailable")
        photo_data_url = None
        if credential.get("photo_ref") and credential.get("kyc_session_id"):
            encrypted_photo = app.state.blobs.get(credential["photo_ref"])
            if encrypted_photo:
                try: photo = _decrypt_data(encrypted_photo, b"kyc:" + credential["kyc_session_id"].encode())
                except Exception: raise HTTPException(503, "Wallet photo unavailable")
                photo_data_url = f"data:{credential.get('photo_content_type') or 'image/jpeg'};base64," + base64.b64encode(photo).decode("ascii")
        with app.state.engine.begin() as log_conn: _append_audit(log_conn, None, "wallet_share_access", f"wallet_id={row._mapping['wallet_id']}; share_id={row._mapping['id']}")
        return {"credential": credential, "photo_data_url": photo_data_url}

    @app.post("/api/wallet/{wallet_id}/revoke")
    def wallet_revoke(wallet_id: str, user: dict[str, Any] = Depends(need("wallet.manage")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT id FROM wallet_items WHERE id=:id AND owner_id=:uid"), {"id": wallet_id, "uid": user["id"]}).first()
        if not row: raise HTTPException(404, "Wallet credential not found")
        conn.execute(wallet_items.update().where(wallet_items.c.id == wallet_id).values(revoked_at=_now()))
        conn.execute(text("UPDATE wallet_shares SET revoked_at=:now WHERE wallet_id=:id"), {"now": _now(), "id": wallet_id})
        _append_audit(conn, user, "wallet_revoke", f"wallet_id={wallet_id}"); return {"ok": True}

    @app.post("/api/kyc/wallet/issue")
    def kyc_wallet_issue(body: dict[str, Any], user: dict[str, Any] = Depends(need("kyc.review")), conn: Connection = Depends(db_dep)):
        session_id = str(body.get("session_id", "")); session = _session(conn, session_id, user, allow_all=True)
        if session["status"] != "passed": raise HTTPException(409, "KYC application must pass checker review before wallet issuance")
        steps = _steps(conn, session_id)
        if any(step["status"] in {"fail", "recapture", "rejected"} for step in steps): raise HTTPException(409, "Failed checks prevent wallet issuance")
        extracted: dict[str, Any] = {}
        for step in steps:
            for field in step.get("evidence", {}).get("extraction", {}).get("fields", []): extracted[field.get("key", "")] = field.get("value", "")
        face_step = next((step for step in reversed(steps) if step["step"] == "face_quality" and step["status"] == "passed"), None)
        photo_ref = face_step.get("evidence", {}).get("blob_key") if face_step else None
        if not photo_ref: raise HTTPException(409, "A retained face capture is required for the wallet credential")
        nid = re_sub_digits(str(extracted.get("nid", "")))
        masked = ("*" * max(0, len(nid) - 4) + nid[-4:]) if nid else str(body.get("nid_ref_masked", ""))
        if not masked: raise HTTPException(422, "No validated masked identity reference is available")
        expires = int(body.get("expires_at") or _now() + 365 * 86400)
        if expires <= _now(): raise HTTPException(422, "Wallet credential expiry must be in the future")
        credential = {"name": extracted.get("name_en") or extracted.get("name_bn") or str(body.get("name", "")), "nid_ref_masked": masked,
                      "verification_level": session["tier"], "expires_at": expires, "issuer": str(body.get("issuer", "Lipi KYC workflow")),
                      "purpose": session["purpose"], "photo_ref": photo_ref, "photo_content_type": face_step.get("evidence", {}).get("content_type") if face_step else None,
                      "consented_at": session["consent"].get("captured_at"), "consent": True, "kyc_session_id": session_id}
        try: encrypted = _encrypt_data(_json(credential).encode(), b"wallet:" + session["owner_id"].encode())
        except RuntimeError as exc: raise HTTPException(503, str(exc))
        wid = str(uuid.uuid4()); conn.execute(wallet_items.insert().values(id=wid, owner_id=session["owner_id"], encrypted_payload=base64.b64encode(encrypted).decode(), expires_at=expires, revoked_at=None, created_at=_now()))
        _append_audit(conn, user, "wallet_issue", f"wallet_id={wid}; session_id={session_id}; consent=true")
        return {"id": wid, "expires_at": expires, "verification_level": session["tier"], "status": "active"}

    @app.post("/api/kyc/wallet/{wallet_id}/revoke")
    def kyc_wallet_revoke(wallet_id: str, user: dict[str, Any] = Depends(need("wallet.manage")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT id FROM wallet_items WHERE id=:id AND owner_id=:uid"), {"id": wallet_id, "uid": user["id"]}).first()
        if not row: raise HTTPException(404, "Wallet credential not found")
        conn.execute(wallet_items.update().where(wallet_items.c.id == wallet_id).values(revoked_at=_now()))
        conn.execute(text("UPDATE wallet_shares SET revoked_at=:now WHERE wallet_id=:id"), {"now": _now(), "id": wallet_id})
        _append_audit(conn, user, "wallet_revoke", f"wallet_id={wallet_id}"); return {"ok": True}

    @app.get("/api/kyc/wallet/{wallet_id}/photo")
    def kyc_wallet_photo(wallet_id: str, user: dict[str, Any] = Depends(need("wallet.view")), conn: Connection = Depends(db_dep)):
        row = conn.execute(text("SELECT * FROM wallet_items WHERE id=:id AND owner_id=:uid"), {"id": wallet_id, "uid": user["id"]}).first()
        if not row or row._mapping["revoked_at"] or row._mapping["expires_at"] <= _now(): raise HTTPException(404, "Wallet credential unavailable")
        try: credential = json.loads(_decrypt_data(base64.b64decode(row._mapping["encrypted_payload"]), b"wallet:" + user["id"].encode()))
        except Exception: raise HTTPException(503, "Wallet credential unavailable")
        key = credential.get("photo_ref"); session_id = credential.get("kyc_session_id")
        encrypted = app.state.blobs.get(key) if key else None
        if not encrypted or not session_id: raise HTTPException(404, "Wallet photo unavailable")
        try: raw = _decrypt_data(encrypted, b"kyc:" + session_id.encode())
        except Exception: raise HTTPException(503, "Wallet photo unavailable")
        _check_bulk_export(conn, user, wallet_id)
        _append_audit(conn, user, "wallet_photo_view", f"wallet_id={wallet_id}")
        return Response(raw, media_type=credential.get("photo_content_type") or "image/jpeg", headers={"Cache-Control": "no-store"})

    @app.post("/api/kyc/sessions")
    def kyc_start(body: KycStartIn, request: Request, user: dict[str, Any] = Depends(need("kyc.create")), conn: Connection = Depends(db_dep)):
        if not body.consent: raise HTTPException(422, "Consent is required before starting Digital KYC")
        if body.tier not in {"simplified", "regular"}: raise HTTPException(422, "Unsupported KYC tier")
        if body.language not in {"ben", "eng", "ben+eng"}: raise HTTPException(422, "Unsupported language")
        cfg = _config(conn).get("kyc", {}); sid = str(uuid.uuid4()); now = _now(); expires = now + max(5, min(120, int(cfg.get("session_minutes", 30)))) * 60
        consent = {"consented": True, "captured_at": now, "language": body.language, "purpose": body.purpose.strip(), "declared_address": body.declared_address, "notice_version": "1.0", "data_categories": ["identity documents", "face quality metadata", "verification decisions", "device and network risk signals"]}
        remote_ip = request.client.host if request.client else "unknown"
        device = {k: str(v)[:200] for k, v in body.device.items() if k in {"device_id", "platform", "user_agent", "camera_source"}}
        trusted_device_ids = set(_config(conn).get("fraud", {}).get("branch_exempt_device_ids", []))
        device["branch_device_exempt"] = bool(device.get("device_id") and device["device_id"] in trusted_device_ids)
        if device["branch_device_exempt"] and user.get("branch_id"):
            device["branch_id"] = str(user["branch_id"])[:100]
        try: device["ip_signal"] = _ip_signal(remote_ip)
        except RuntimeError as exc: raise HTTPException(503, str(exc))
        conn.execute(kyc_sessions.insert().values(id=sid, owner_id=user["id"], status="in_progress", tier=body.tier, consent_json=_seal_json(consent, b"kyc-consent:"+sid.encode()), purpose=_seal_json(body.purpose.strip(), b"kyc-purpose:"+sid.encode()), device_json=_seal_json(device, b"kyc-device:"+sid.encode()), created_at=now, expires_at=expires, version=1))
        _step(conn, sid, "consent", "passed", {"purpose": body.purpose.strip(), "language": body.language, "notice_version": "1.0"})
        _append_audit(conn, user, "kyc_session_start", f"session_id={sid}; tier={body.tier}")
        return {"id": sid, "status": "in_progress", "tier": body.tier, "created_at": now, "expires_at": expires, "version": 1, "steps": _steps(conn, sid)}

    @app.post("/api/kyc/sessions/{session_id}/document")
    async def kyc_document(session_id: str, request: Request, file: UploadFile = File(...), document_type: str = "nid", side: str = "front", user: dict[str, Any] = Depends(need("kyc.create")), conn: Connection = Depends(db_dep)):
        session = _session(conn, session_id, user)
        if session["status"] != "in_progress": raise HTTPException(409, "KYC session is not open")
        if document_type not in {"nid", "passport", "driving_licence", "utility_bill"} or side not in {"front", "back", "single"}: raise HTTPException(422, "Unsupported document type or side")
        data = await file.read(10 * 1024 * 1024 + 1)
        if len(data) > 10 * 1024 * 1024: raise HTTPException(413, "Document image exceeds 10 MB")
        # Preserve the encrypted evidence reference; never place image content in application logs.
        evidence_id = str(uuid.uuid4()); blob_key = f"kyc/{session_id}/{evidence_id}"
        try: encrypted = _encrypt_data(data, b"kyc:" + session_id.encode())
        except RuntimeError as exc: raise HTTPException(503, str(exc))
        app.state.blobs.put(blob_key, encrypted, "application/octet-stream")
        ext = (file.content_type or "").lower()
        quality = _document_quality(data)
        cfg = _config(conn)
        extraction = {"status": "not_configured", "fields": [], "provider": "OpenAI server-side adapter"}
        mrz = {"status": "not_applicable"}
        mock_mode = os.getenv("LIPI_MOCK_PROVIDERS", "").lower() == "true"
        if cfg.get("allowAI") and (mock_mode or (os.getenv("OPENAI_API_KEY") and os.getenv("OPENAI_MODEL"))) and ext in {"image/jpeg", "image/png", "image/webp"}:
            try:
                template_row = conn.execute(text("SELECT payload FROM templates WHERE id='kyc_identity_document'")).first()
                template = _loads(template_row._mapping["payload"], {})
                encoded = base64.b64encode(data).decode("ascii")
                raw, _usage = await request.app.state.recognizer.recognize(f"data:{ext};base64,{encoded}", "form", session["consent"].get("language", "ben+eng"), template)
                fields = _strict_recognition("form", raw, template)["fields"]
                extraction = {"status": "extracted", "fields": fields, "provider": os.getenv("OPENAI_MODEL")}
                if document_type == "passport":
                    raw_text, _usage = await request.app.state.recognizer.recognize(f"data:{ext};base64,{encoded}", "ocr", session["consent"].get("language", "ben+eng"), None)
                    mrz = parse_mrz(str(raw_text.get("text", "")))
            except Exception:
                extraction = {"status": "manual_review", "fields": [], "provider": "OpenAI extraction unavailable"}
        extracted = {f["key"]: f["value"] for f in extraction.get("fields", [])}
        expiry_value = str(extracted.get("expiry", ""))
        expired = False
        if expiry_value:
            parsed_expiry = None
            for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y"):
                try: parsed_expiry = datetime.strptime(expiry_value, fmt).date(); break
                except ValueError: pass
            expired = parsed_expiry is not None and parsed_expiry < date.today()
        risk = _risk(conn, session, extracted, expired)
        if app.state.document_verifier:
            try:
                provider_timeout = max(0.001, min(60.0, float(os.getenv("BIOMETRIC_PROVIDER_TIMEOUT_SECONDS", "8"))))
                doc_provider = await asyncio.wait_for(asyncio.to_thread(app.state.document_verifier.assess, data, document_type, side), timeout=provider_timeout)
                if not isinstance(doc_provider, dict): raise TypeError("invalid document adapter response")
            except TimeoutError:
                logger.warning("document_provider_timeout")
                doc_provider = {"status": "manual_review", "flags": ["document_provider_timeout"]}
            except Exception:
                logger.warning("document_provider_error")
                doc_provider = {"status": "manual_review", "flags": ["document_provider_error"]}
        else:
            doc_provider = {"status": "manual_review", "flags": ["document_classifier_not_configured", "tamper_check_not_configured"]}
        try:
            provider_score = float(doc_provider.get("score")) if doc_provider.get("score") is not None else None
        except (TypeError, ValueError):
            provider_score = None
        if provider_score is not None and provider_score < 60:
            doc_provider = {**doc_provider, "status": "manual_review", "flags": list(doc_provider.get("flags", [])) + ["document_provider_low_score"]}
        flags = list(quality.get("flags", [])) + list(doc_provider.get("flags", []))
        fields_with_flags = [f for f in extraction.get("fields", []) if f.get("flags")]
        invalid_nid = any(f.get("key") == "nid" and "nid_length" in f.get("flags", []) for f in extraction.get("fields", []))
        has_identity_pair = bool(extracted.get("nid") and (extracted.get("name_en") or extracted.get("name_bn")))
        if fields_with_flags: flags.append("extracted_field_validation")
        if extraction.get("status") != "extracted": flags.append("extraction_not_available")
        if expired: flags.append("document_expired")
        if risk["reasons"]: flags.extend(risk["reasons"])
        if mrz.get("status") == "parsed" and not mrz.get("all_valid"): flags.append("mrz_check_digit_failed")
        status = "fail" if risk["route"] == "reject" else "passed" if doc_provider.get("status") == "passed" and not flags else "manual_review"
        lower_flags = [x.lower() for x in flags]
        fraud_signals = {
            "tampered_document": any(x in lower_flags for x in ("tampered_document", "tamper_detected", "altered_document")) or str(doc_provider.get("tamper", "")).lower() in {"suspect", "tampered", "high_risk"},
            "expired_document": expired,
            "mrz_mismatch": mrz.get("status") == "parsed" and not mrz.get("all_valid"),
            "duplicate_nid": any("duplicate_nid" in x for x in lower_flags),
            "synthetic_identity": bool(invalid_nid and has_identity_pair),
            "printed_photo_document": any("printed_photo" in x for x in lower_flags),
            "screen_photo_moire": any(any(y in x for y in ("moire", "screen_photo", "screen_capture")) for x in lower_flags),
            "forged_indicator": any("forg" in x for x in lower_flags),
        }
        session_device = session.get("device") or {}
        fraud_links = {"nid": str(extracted.get("nid", "")), "phone": str(extracted.get("mobile", "")), "session": session_id,
                       "branch_device_exempt": str(session_device.get("branch_device_exempt", False))}
        if not session_device.get("branch_device_exempt"): fraud_links["device"] = str(session_device.get("device_id", ""))
        fraud = _record_fraud_check(conn, user, "document", fraud_signals, [evidence_id], {}, fraud_links)
        if fraud["decision"] == "block": status = "fail"
        elif fraud["decision"] == "review" and status == "passed": status = "manual_review"
        step_data = {"evidence_id": evidence_id, "blob_key": blob_key, "document_type": document_type, "side": side, "content_type": ext, "bytes": len(data), "quality": quality, "classification": doc_provider.get("classification", {"label": document_type, "source": "user_selected"}), "tamper": doc_provider.get("tamper", "not_configured"), "flags": sorted(set(flags)), "extraction": extraction, "mrz": mrz, "barcode_qr": "not_configured", "risk": risk, "fraud_check": fraud}
        _step(conn, session_id, "document_capture", status, step_data, doc_provider.get("score"))
        conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == session_id).values(status="in_progress" if status == "passed" else "review", version=session["version"] + 1))
        _append_audit(conn, user, "kyc_document_capture", f"session_id={session_id}; type={document_type}; side={side}; evidence_id={evidence_id}; status={status}")
        return {"evidence_id": evidence_id, "status": status, "flags": sorted(set(flags)), "extraction": extraction, "mrz": mrz, "risk": risk, "fraud": fraud, "session_status": "in_progress" if status == "passed" else "review"}

    @app.post("/api/kyc/sessions/{session_id}/face")
    def kyc_face(session_id: str, body: dict[str, Any], user: dict[str, Any] = Depends(need("bio.verify")), conn: Connection = Depends(db_dep)):
        session = _session(conn, session_id, user)
        if session["status"] not in {"in_progress", "review"}: raise HTTPException(409, "KYC session is closed")
        metrics = body.get("metrics") if isinstance(body.get("metrics"), dict) else {}
        width, height = int(metrics.get("width", 0) or 0), int(metrics.get("height", 0) or 0)
        brightness, sharpness = float(metrics.get("brightness", 0) or 0), float(metrics.get("sharpness", 0) or 0)
        reasons = []
        if min(width, height) < 480: reasons.append("increase_image_size")
        if brightness < 40: reasons.append("move_to_better_lighting")
        elif brightness > 215: reasons.append("reduce_glare_or_backlight")
        if sharpness < 20: reasons.append("hold_camera_steady")
        score = max(0, min(100, 100 - len(reasons) * 25)); status = "passed" if score >= int(_config(conn).get("kyc", {}).get("quality_min_score", 60)) else "recapture"
        image_value = body.get("image")
        blob_key = None; exact_digest = None; face_content_type = None
        if image_value:
            try:
                image_data, face_content_type = image_bytes(str(image_value))
                encoded_key = os.getenv("DATA_ENCRYPTION_KEY", "")
                digest_key = base64.urlsafe_b64decode(encoded_key + "=" * (-len(encoded_key) % 4))
                exact_digest = hmac.new(digest_key, image_data, hashlib.sha256).hexdigest()
                blob_key = f"kyc/{session_id}/face-{uuid.uuid4()}"
                app.state.blobs.put(blob_key, _encrypt_data(image_data, b"kyc:" + session_id.encode()), "application/octet-stream")
            except ValueError as exc: raise HTTPException(422, str(exc))
            except RuntimeError as exc: raise HTTPException(503, str(exc))
        duplicate_exact_capture = False
        if exact_digest:
            for other in conn.execute(text("SELECT id FROM kyc_sessions WHERE id<>:id AND status IN ('in_progress','review','passed','manual_review')"), {"id": session_id}).all():
                if any(step.get("step") == "face_quality" and step.get("evidence", {}).get("exact_capture_digest") == exact_digest for step in _steps(conn, other._mapping["id"])):
                    duplicate_exact_capture = True; break
        if duplicate_exact_capture: reasons.append("exact_face_capture_reuse")
        if duplicate_exact_capture: status = "manual_review"
        evidence = {"quality_source": "client_metrics", "metrics": {k: metrics.get(k) for k in ("width", "height", "brightness", "sharpness", "face_box_ratio", "yaw", "pitch")}, "checks": {"pose": "not_measured" if metrics.get("yaw") is None else "client_estimate", "occlusion": "not_measured", "illumination": "client_metric", "sharpness": "client_metric"}, "recapture_reasons": reasons, "flags": ["exact_face_capture_reuse"] if duplicate_exact_capture else [], "exact_capture_digest": exact_digest, "nonce_id": body.get("challenge_id"), "camera_source": body.get("camera_source", "unavailable"), "blob_key": blob_key, "content_type": face_content_type, "image_retention_days": int(_config(conn).get("kyc", {}).get("raw_image_retention_days", 90)) if blob_key else 0}
        face_links = {**_session_device_links(session, session_id), "face": exact_digest or ""}
        fraud = _record_fraud_check(conn, user, "biometric", {"duplicate_face": duplicate_exact_capture}, [blob_key] if blob_key else [session_id], {}, face_links)
        evidence["fraud_check"] = fraud
        if fraud["decision"] == "review": status = "manual_review"
        _step(conn, session_id, "face_quality", status, evidence, score)
        conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == session_id).values(status="in_progress" if status == "passed" else "review", version=session["version"] + 1))
        _append_audit(conn, user, "kyc_face_quality", f"session_id={session_id}; status={status}; score={score}")
        return {"status": status, "score": score, "recapture_reasons": reasons, "flags": evidence["flags"], "fraud": fraud, "image_retained": bool(blob_key)}

    @app.post("/api/kyc/sessions/{session_id}/liveness")
    async def kyc_liveness(session_id: str, body: dict[str, Any], user: dict[str, Any] = Depends(need("bio.verify")), conn: Connection = Depends(db_dep)):
        session = _session(conn, session_id, user)
        challenge_id = str(body.get("challenge_id", "")); nonce = str(body.get("nonce", ""))
        row = conn.execute(text("SELECT * FROM kyc_challenges WHERE id=:id AND session_id=:sid"), {"id": challenge_id, "sid": session_id}).first()
        if not row or row._mapping["used_at"] or row._mapping["expires_at"] < _now() or hashlib.sha256(nonce.encode()).hexdigest() != row._mapping["nonce_hash"]: raise HTTPException(409, "Challenge is invalid, expired or already used")
        conn.execute(kyc_challenges.update().where(kyc_challenges.c.id == challenge_id).values(used_at=_now()))
        provider = app.state.pad_provider
        if provider:
            try:
                provider_timeout = max(0.001, min(60.0, float(os.getenv("BIOMETRIC_PROVIDER_TIMEOUT_SECONDS", "8"))))
                result = await asyncio.wait_for(asyncio.to_thread(provider.assess, body), timeout=provider_timeout)
                if not isinstance(result, dict): raise TypeError("invalid PAD adapter response")
                status = result.get("status", "manual_review"); score = result.get("score"); evidence = result
                if status == "passed" and score is not None and float(score) < float(_config(conn).get("kyc", {}).get("pad_threshold", 70)):
                    status = "manual_review"; evidence = {**evidence, "reason": "pad_score_below_configured_threshold", "provider_status": "low_score"}
            except TimeoutError:
                logger.warning("pad_provider_timeout")
                status = "manual_review"; score = None; evidence = {"decision": status, "reason": "pad_provider_timeout", "nonce_bound": True, "attack_species": "not_tested", "image_retained": False}
            except Exception:
                logger.warning("pad_provider_error")
                status = "manual_review"; score = None; evidence = {"decision": status, "reason": "pad_provider_error", "nonce_bound": True, "attack_species": "not_tested", "image_retained": False}
        else:
            status = "manual_review"; score = None; evidence = {"decision": status, "reason": "PAD provider not configured", "challenge": row._mapping["challenge"], "nonce_bound": True, "replay_window_seconds": 120, "camera_attestation": "not_available", "virtual_camera_detection": "not_available", "depth_signal": "not_available", "texture_moire_reflection": "not_measured", "image_retained": False}
        species = str(evidence.get("attack_species", "")).casefold()
        fraud_signals = {"pad_photo_attack": species in {"printed_photo", "photo", "photo_attack"},
                         "pad_replay_attack": species in {"screen_replay", "video_replay", "replay"},
                         "pad_mask_attack": species in {"mask", "mask_attack"},
                         "session_replay": not bool(evidence.get("nonce_bound", True))}
        fraud = _record_fraud_check(conn, user, "biometric", fraud_signals, [session_id, challenge_id], {}, _session_device_links(session, session_id))
        evidence["fraud_check"] = fraud
        if fraud["decision"] == "block": status = "fail"
        elif fraud["decision"] == "review" and status == "passed": status = "manual_review"
        _step(conn, session_id, "liveness_pad", status, evidence, score)
        conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == session_id).values(status="review", version=session["version"] + 1))
        _append_audit(conn, user, "kyc_liveness", f"session_id={session_id}; status={status}")
        return {"status": status, "score": score, "evidence": evidence, "fraud": fraud}

    @app.post("/api/kyc/sessions/{session_id}/challenge")
    def kyc_challenge(session_id: str, user: dict[str, Any] = Depends(need("bio.verify")), conn: Connection = Depends(db_dep)):
        session = _session(conn, session_id, user)
        if session["status"] in {"passed", "rejected", "expired"}: raise HTTPException(409, "KYC session is closed")
        challenge_id = str(uuid.uuid4()); nonce = secrets.token_urlsafe(24); action = secrets.choice(["turn_left", "turn_right", "blink"])
        conn.execute(kyc_challenges.insert().values(id=challenge_id, session_id=session_id, nonce_hash=hashlib.sha256(nonce.encode()).hexdigest(), challenge=action, expires_at=_now() + 120, used_at=None))
        _append_audit(conn, user, "kyc_challenge_issue", f"session_id={session_id}; challenge_id={challenge_id}")
        return {"challenge_id": challenge_id, "nonce": nonce, "action": action, "expires_at": _now() + 120}

    @app.post("/api/kyc/sessions/{session_id}/match")
    async def kyc_match(session_id: str, body: dict[str, Any], user: dict[str, Any] = Depends(need("bio.verify")), conn: Connection = Depends(db_dep)):
        session = _session(conn, session_id, user)
        quality = [s for s in _steps(conn, session_id) if s["step"] == "face_quality"]
        latest = quality[-1] if quality else None
        if not latest or latest["status"] != "passed": raise HTTPException(409, "Face quality gate must pass before matching")
        provider = app.state.face_verifier
        if not provider: raise HTTPException(503, "Face verification provider is not configured; route this application to manual review")
        try:
            provider_timeout = max(0.001, min(60.0, float(os.getenv("BIOMETRIC_PROVIDER_TIMEOUT_SECONDS", "8"))))
            result = await asyncio.wait_for(provider.compare(body.get("probe_image"), body.get("reference_image")), timeout=provider_timeout)
            if not isinstance(result, dict): raise TypeError("invalid face adapter response")
            score = float(result.get("score", 0))
        except TimeoutError:
            logger.warning("face_provider_timeout")
            _step(conn, session_id, "face_match", "manual_review", {"reason": "face_provider_timeout", "raw_images_retained": False}, None, user["id"])
            conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == session_id).values(status="review", version=session["version"] + 1))
            _append_audit(conn, user, "kyc_face_match", f"session_id={session_id}; status=manual_review; reason=provider_timeout")
            return {"status": "manual_review", "score": None, "reason": "face_provider_timeout", "manual_review": True}
        except Exception:
            logger.warning("face_provider_error")
            _step(conn, session_id, "face_match", "manual_review", {"reason": "face_provider_error", "raw_images_retained": False}, None, user["id"])
            conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == session_id).values(status="review", version=session["version"] + 1))
            _append_audit(conn, user, "kyc_face_match", f"session_id={session_id}; status=manual_review; reason=provider_error")
            return {"status": "manual_review", "score": None, "reason": "face_provider_error", "manual_review": True}
        cfg = _config(conn).get("kyc", {}); threshold = float(cfg.get("face_match_threshold", 80)); margin = float(cfg.get("face_manual_margin", 8))
        status = "passed" if score >= threshold else "manual_review"
        evidence = {"score": score, "threshold": threshold, "manual_margin": margin, "decision": status, "provider": result.get("provider", "configured"), "raw_images_retained": False, "near_threshold": abs(score - threshold) <= margin}
        face_match_risk = 0.0 if score >= threshold else max(0.0, min(100.0, 100.0 - score))
        fraud = _record_fraud_check(conn, user, "biometric", {"document_face_mismatch": score < threshold}, [session_id], {"face_match_risk": face_match_risk}, {"session": session_id})
        evidence["fraud_check"] = fraud
        if fraud["decision"] == "block": status = "manual_review"
        _step(conn, session_id, "face_match", status, evidence, score)
        conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == session_id).values(status="in_progress" if status == "passed" else "review", version=session["version"] + 1))
        _append_audit(conn, user, "kyc_face_match", f"session_id={session_id}; status={status}; score={score}")
        return {"status": status, "score": score, "threshold": threshold, "manual_review": status != "passed", "evidence": evidence, "fraud": fraud}

    @app.post("/api/kyc/sessions/{session_id}/decision")
    def kyc_decision(session_id: str, body: dict[str, str], request: Request, user: dict[str, Any] = Depends(need("kyc.review")), conn: Connection = Depends(db_dep)):
        session = _session(conn, session_id, user, allow_all=True)
        maker = session["owner_id"]; decision = body.get("decision"); reason = str(body.get("reason", "")).strip()
        if decision not in {"approve", "manual_review", "reject"} or len(reason) < 5: raise HTTPException(422, "Decision and reason are required")
        if maker == user["id"]:
            _record_fraud_check(conn, user, "dms", {"maker_checker_attempt": True}, [session_id], {}, {}, "maker_checker_attempt")
            request.state.persist_denial_audit = True
            raise HTTPException(403, "Maker cannot approve or reject their own application")
        if decision == "approve":
            steps = _steps(conn, session_id)
            blocked = [s for s in steps if s["status"] in {"fail", "recapture", "rejected"}]
            if blocked: raise HTTPException(409, "Failed steps must be resolved before approval")
        status = "passed" if decision == "approve" else "rejected" if decision == "reject" else "review"
        did = str(uuid.uuid4()); conn.execute(kyc_decisions.insert().values(id=did, session_id=session_id, maker_id=maker, checker_id=user["id"], decision=decision, reason=reason, created_at=_now()))
        _step(conn, session_id, "decision", status, {"maker_id": maker, "checker_id": user["id"], "reason": reason}, None, user["id"])
        conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == session_id).values(status=status, version=session["version"] + 1))
        _append_audit(conn, user, "kyc_decision", f"session_id={session_id}; decision={decision}; maker={maker}")
        return {"id": did, "status": status, "maker_id": maker, "checker_id": user["id"]}

    @app.get("/api/kyc/sessions/{session_id}")
    def kyc_get(session_id: str, user: dict[str, Any] = Depends(need("kyc.create")), conn: Connection = Depends(db_dep)):
        value = _session(conn, session_id, user, allow_all=_perm(conn, user, "kyc.review"))
        value["steps"] = _steps(conn, session_id)
        _append_audit(conn, user, "kyc_application_view", f"session_id={session_id}")
        return value

    @app.get("/api/kyc/applications")
    def kyc_applications(user: dict[str, Any] = Depends(need("kyc.review")), conn: Connection = Depends(db_dep), status: str | None = None):
        query = "SELECT * FROM kyc_sessions"; params: dict[str, Any] = {}
        if status: query += " WHERE status=:status"; params["status"] = status
        rows = conn.execute(text(query + " ORDER BY created_at DESC"), params).all()
        out = []
        for row in rows:
            s = _session(conn, row._mapping["id"], user, allow_all=True); s["steps"] = _steps(conn, s["id"]); out.append(s)
        _append_audit(conn, user, "kyc_application_list", f"count={len(out)}; status={status or 'all'}")
        return out

    @app.get("/api/kyc/sessions/{session_id}/evidence")
    def kyc_evidence(session_id: str, user: dict[str, Any] = Depends(need("kyc.create")), conn: Connection = Depends(db_dep)):
        session = _session(conn, session_id, user, allow_all=_perm(conn, user, "kyc.review")); session["steps"] = _steps(conn, session_id)
        decisions = [dict(r._mapping) for r in conn.execute(text("SELECT * FROM kyc_decisions WHERE session_id=:id ORDER BY created_at"), {"id": session_id}).all()]
        _check_bulk_export(conn, user, session_id)
        _append_audit(conn, user, "kyc_evidence_export", f"session_id={session_id}")
        audit = [dict(r._mapping) for r in conn.execute(text("SELECT * FROM audit_log WHERE detail LIKE :needle ORDER BY at"), {"needle": f"%{session_id}%"}).all()]
        return {"application": session, "decisions": decisions, "audit": audit, "export_format": "JSON evidence manifest; PDF/A generation is not configured"}

    @app.post("/api/kyc/sessions/{session_id}/retention-delete")
    def kyc_retention_delete(session_id: str, user: dict[str, Any] = Depends(need("kyc.review")), conn: Connection = Depends(db_dep)):
        _session(conn, session_id, user, allow_all=True)
        result = _run_kyc_retention_sweep(conn, app, user, session_id=session_id)
        _append_audit(conn, user, "kyc_retention_delete", f"session_id={session_id}; blobs={result['deleted_image_blobs']}")
        conn.commit()
        _delete_retained_blobs(app, conn, user, result)
        return {**result, "status": "completed"}

    @app.post("/api/kyc/retention/sweep")
    def kyc_retention_sweep(user: dict[str, Any] = Depends(need("adm.settings")), conn: Connection = Depends(db_dep)):
        result = _run_kyc_retention_sweep(conn, app, user)
        conn.commit()
        _delete_retained_blobs(app, conn, user, result)
        return result

    @app.post("/api/kyc/sessions/{session_id}/renew")
    def kyc_renew(session_id: str, body: KycStartIn, request: Request, user: dict[str, Any] = Depends(need("kyc.create")), conn: Connection = Depends(db_dep)):
        old = _session(conn, session_id, user)
        if not body.consent: raise HTTPException(422, "Consent is required before periodic review")
        if body.tier not in {"simplified", "regular"}: raise HTTPException(422, "Unsupported KYC tier")
        now = _now(); sid = str(uuid.uuid4()); cfg = _config(conn).get("kyc", {})
        consent = {"consented": True, "captured_at": now, "language": body.language, "purpose": body.purpose.strip(), "declared_address": body.declared_address, "notice_version": "1.0", "re_kyc_of": session_id, "data_categories": ["identity documents", "face quality metadata", "verification decisions", "device and network risk signals"]}
        device = {k: str(v)[:200] for k,v in body.device.items() if k in {"device_id", "platform", "user_agent", "camera_source"}}
        ip = request.client.host if request.client else "unknown"
        try: device["ip_signal"] = _ip_signal(ip)
        except RuntimeError as exc: raise HTTPException(503, str(exc))
        expires = now + max(5, min(120, int(cfg.get("session_minutes",30))))*60
        conn.execute(kyc_sessions.insert().values(id=sid, owner_id=user["id"], status="in_progress", tier=body.tier, consent_json=_seal_json(consent,b"kyc-consent:"+sid.encode()), purpose=_seal_json(body.purpose.strip(),b"kyc-purpose:"+sid.encode()), device_json=_seal_json(device,b"kyc-device:"+sid.encode()), created_at=now, expires_at=expires, version=old["version"]+1))
        _step(conn,sid,"periodic_review","passed",{"previous_session_id":session_id,"previous_version":old["version"]})
        _append_audit(conn,user,"kyc_renew",f"session_id={sid}; previous={session_id}")
        return {"id":sid,"status":"in_progress","tier":body.tier,"created_at":now,"expires_at":expires,"version":old["version"]+1}

    @app.get("/api/kyc/reports/funnel")
    def kyc_report(user: dict[str, Any] = Depends(need("kyc.report")), conn: Connection = Depends(db_dep)):
        rows = conn.execute(text("SELECT status,COUNT(*) n FROM kyc_sessions GROUP BY status")).all()
        steps = conn.execute(text("SELECT step,status,COUNT(*) n FROM kyc_steps GROUP BY step,status ORDER BY step,status")).all()
        return {"funnel": {r._mapping["status"]: r._mapping["n"] for r in rows}, "step_funnel": [{"step": r._mapping["step"], "status": r._mapping["status"], "count": r._mapping["n"]} for r in steps], "score_distribution": "not measured until real providers and test sets are configured", "branch_agent_productivity": "not collected"}

    @app.post("/api/kyc/sessions/{session_id}/provider-checks")
    def kyc_provider_checks(session_id: str, user: dict[str, Any] = Depends(need("kyc.create")), conn: Connection = Depends(db_dep)):
        session = _session(conn, session_id, user)
        checks = {}
        for name, provider in (("screening", app.state.screening_provider), ("nid_verification", app.state.nid_provider), ("core_banking", app.state.core_banking_provider)):
            checks[name] = provider.check(session) if provider else {"status": "not_configured", "results": None}
        _step(conn, session_id, "provider_checks", "manual_review", checks)
        conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == session_id).values(status="review", version=session["version"] + 1))
        _append_audit(conn, user, "kyc_provider_checks", f"session_id={session_id}; integrations=3")
        return checks

    @app.post("/api/kyc/sessions/{session_id}/video")
    def kyc_video_state(session_id: str, body: dict[str, Any], user: dict[str, Any] = Depends(need("kyc.create")), conn: Connection = Depends(db_dep)):
        session = _session(conn, session_id, user)
        state = str(body.get("state", "scheduled"))
        if state not in {"scheduled", "ready", "in_progress", "completed", "cancelled"}: raise HTTPException(422, "Invalid video KYC state")
        evidence = {"state": state, "provider": "mock workflow; WebRTC provider not configured", "recording_consent": bool(body.get("recording_consent", False)), "agent_checklist": body.get("agent_checklist", []), "decision": body.get("decision"), "recording_retention_days": int(_config(conn).get("kyc", {}).get("raw_image_retention_days", 90))}
        _step(conn, session_id, "video_kyc", "manual_review", evidence, None, user["id"])
        conn.execute(kyc_sessions.update().where(kyc_sessions.c.id == session_id).values(status="review", version=session["version"] + 1)); _append_audit(conn, user, "kyc_video_state", f"session_id={session_id}; state={state}")
        return evidence

    @app.get("/api/biometrics/status")
    def biometrics_status(user: dict[str, Any] = Depends(auth_dep)):
        return {"face_verifier": "configured" if app.state.face_verifier else "not configured", "pad_provider": "configured" if app.state.pad_provider else "not configured", "quality_method": "client metric gate; pose and occlusion require a configured face-quality provider"}

    @app.get("/api/biometrics/challenge")
    def biometric_challenge(user: dict[str, Any] = Depends(need("bio.verify")), conn: Connection = Depends(db_dep)):
        challenge_id = str(uuid.uuid4()); nonce = secrets.token_urlsafe(24); challenge = secrets.choice(["turn_left", "turn_right", "blink"])
        conn.execute(kyc_challenges.insert().values(id=challenge_id, session_id="standalone:" + user["id"], nonce_hash=hashlib.sha256(nonce.encode()).hexdigest(), challenge=challenge, expires_at=_now() + 120, used_at=None))
        _append_audit(conn, user, "biometric_challenge", f"challenge_id={challenge_id}")
        return {"challenge_id": challenge_id, "nonce": nonce, "action": challenge, "expires_at": _now() + 120}

    @app.post("/api/biometrics/quality")
    def biometric_quality(body: dict[str, Any], user: dict[str, Any] = Depends(need("bio.verify")), conn: Connection = Depends(db_dep)):
        metrics = body.get("metrics", {}); width = int(metrics.get("width", 0)); height = int(metrics.get("height", 0)); brightness = float(metrics.get("brightness", 0)); sharpness = float(metrics.get("sharpness", 0))
        reasons = []
        if min(width, height) < 480: reasons.append("Increase image size / ছবি আরও কাছে আনুন")
        if brightness < 40: reasons.append("Improve lighting / আলো বাড়ান")
        elif brightness > 215: reasons.append("Reduce glare / আলো প্রতিফলন কমান")
        if sharpness < 20: reasons.append("Hold camera steady / ক্যামেরা স্থির রাখুন")
        score = max(0, 100 - 25 * len(reasons)); gate = score >= int(_config(conn).get("kyc", {}).get("quality_min_score", 60))
        _append_audit(conn, user, "biometric_quality", f"status={'passed' if gate else 'recapture'}; score={score}; raw_image_retained=false")
        return {"status": "passed" if gate else "recapture", "score": score, "recapture_reasons": reasons, "checks": {"pose": "not_measured", "occlusion": "not_measured", "illumination": brightness, "sharpness": sharpness, "image_size": [width, height]}, "metadata_format": "JPEG capture metadata; ISO/IEC 39794-5 encoding not implemented"}

    @app.post("/api/biometrics/match")
    async def biometric_match(body: dict[str, Any], user: dict[str, Any] = Depends(need("bio.verify")), conn: Connection = Depends(db_dep)):
        provider = app.state.face_verifier
        if not provider: return {"status": "manual_review", "score": None, "reason": "Face verification provider not configured; no automatic rejection", "far": "unmeasured", "frr": "unmeasured"}
        result = await provider.compare(body.get("probe_image"), body.get("reference_image")); score = float(result.get("score", 0)); cfg = _config(conn).get("kyc", {}); threshold = float(cfg.get("face_match_threshold", 80)); margin = float(cfg.get("face_manual_margin", 8))
        status = "matched" if score >= threshold + margin else "manual_review"
        _append_audit(conn, user, "biometric_match", f"status={status}; score={score}; threshold={threshold}")
        return {"status": status, "score": score, "threshold": threshold, "manual_review": status != "matched", "far": "unmeasured", "frr": "unmeasured", "provider": result.get("provider", "configured")}

    if os.getenv("LIPI_SERVE_FRONTEND", "true").lower() == "true":
        from pathlib import Path
        ui_root = Path(__file__).resolve().parents[2]
        if (ui_root / "index.html").is_file():
            app.mount("/", StaticFiles(directory=ui_root, html=True), name="lipi-ui")

    return app




"""API and security checks using synthetic images and mock providers only."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import secrets
import tempfile
import time
import unittest
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DatabaseError

from backend.app.main import create_app, _record_fraud_check, _init_db, _open_json, _derive_operational_fraud_signals, _append_audit
from backend.app.recognition import OpenAIResponsesRecognizer, validate_fields
from backend.app.storage import BlobStore


class MemoryBlobs:
    def __init__(self, delegate=None): self.values: dict[str, bytes] = {}; self.on_delete = None; self.delegate = delegate
    def put(self, key: str, body: bytes, content_type: str) -> None:
        if self.delegate: self.delegate.put(key, body, content_type)
        self.values[key] = body
    def get(self, key: str) -> bytes | None: return self.delegate.get(key) if self.delegate else self.values.get(key)
    def delete(self, key: str) -> None:
        if self.on_delete: self.on_delete(key)
        if self.delegate: self.delegate.delete(key)
        self.values.pop(key, None)


class StubRecognizer:
    def __init__(self): self.invalid = False; self.kyc_expired = False; self.bad_form = False; self.kyc_nid = None; self.kyc_mobile = None
    async def recognize(self, image, mode, lang, template=None):
        if self.invalid: return {"unexpected": True}, {"input_tokens": 1, "output_tokens": 1}
        if mode == "ocr": return {"text": "বাংলা ১২৩\nEnglish line"}, {"input_tokens": 12, "output_tokens": 7}
        if mode == "icr": return {"text": "হাতে লেখা লাইন", "lines": [{"text": "হাতে লেখা লাইন", "confidence": 52, "is_handwritten": True}]}, {"input_tokens": 13, "output_tokens": 8}
        fields = []
        for definition in template["fields"]:
            key, kind = definition["key"], definition["type"]
            value, confidence = "", 92
            if key == "name": value = "Amina Akter"
            elif key == "name_bn": value = "আমিনা আক্তার"
            elif key == "name_en": value = "Amina Akter"
            elif key == "nid": value = (self.kyc_nid or "1234567890") if not self.bad_form else "123"
            elif key == "mobile": value = (self.kyc_mobile or "01712345678") if not self.bad_form else "123"
            elif key == "dob": value = "1990-01-02"
            elif key == "expiry": value = "2020-01-01" if self.kyc_expired else "2035-01-01"
            elif key == "address": value = "Dhaka"
            elif key == "amount_figures": value = "1000"
            elif key == "amount_words": value = "two thousand"
            elif key == "date": value = "2020-01-01" if self.bad_form else "2035-01-01"
            elif kind == "checkbox": value = "yes"
            elif kind in {"account", "digits"}: value = "12345678"
            else: value = "Synthetic value"
            if self.bad_form and key == "amount_words": confidence = 55
            fields.append({"key": key, "value": value, "raw_text": value, "confidence": confidence, "zone": None})
        return {"fields": fields}, {"input_tokens": 20, "output_tokens": 12}


class ScoreFaceVerifier:
    def __init__(self, scores): self.scores = list(scores)
    async def compare(self, probe, reference):
        score = self.scores.pop(0)
        return {"status": "synthetic_test", "score": score, "provider": "test adapter"}


class BrokenDocumentVerifier:
    def assess(self, data, document_type, side): raise RuntimeError("synthetic adapter failure")


class SlowDocumentVerifier:
    def assess(self, data, document_type, side):
        time.sleep(0.25)
        return {"status": "passed", "score": 99, "flags": []}


class LowScoreDocumentVerifier:
    def assess(self, data, document_type, side): return {"status": "passed", "score": 20, "flags": []}


class BrokenPADProvider:
    def assess(self, body): raise RuntimeError("synthetic PAD adapter failure")


class SlowPADProvider:
    def assess(self, body):
        time.sleep(0.25)
        return {"status": "passed", "score": 99, "nonce_bound": True, "attack_species": "not_tested"}


class LowScorePADProvider:
    def assess(self, body): return {"status": "passed", "score": 20, "nonce_bound": True, "attack_species": "not_tested"}


class BrokenFaceVerifier:
    async def compare(self, probe, reference): raise RuntimeError("synthetic face adapter failure")


class SlowFaceVerifier:
    async def compare(self, probe, reference):
        import asyncio
        await asyncio.sleep(0.25)
        return {"status": "synthetic_test", "score": 99}


def synthetic_png() -> bytes:
    image = Image.effect_noise((900, 900), 70).convert("RGB")
    draw = ImageDraw.Draw(image)
    for y in range(0, 900, 90): draw.line((0, y, 899, y), fill=(25, 25, 25), width=2)
    out = io.BytesIO(); image.save(out, "PNG"); return out.getvalue()


class LipiApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp.name) / "test.sqlite3")
        self.test_schema = None; self.schema_engine = None
        configured_db = os.getenv("LIPI_TEST_DATABASE_URL", "").strip()
        if configured_db:
            self.test_schema = "lipi_test_" + secrets.token_hex(8)
            self.schema_engine = create_engine(configured_db, future=True, pool_pre_ping=True)
            with self.schema_engine.begin() as conn: conn.exec_driver_sql(f'CREATE SCHEMA "{self.test_schema}"')
            base_url = make_url(configured_db)
            query = dict(base_url.query); query["options"] = f"-csearch_path={self.test_schema}"
            self.db_url = str(base_url.set(query=query))
        else:
            self.db_url = f"sqlite:///{self.db_path}"
        self.passwords = {name: secrets.token_urlsafe(20) for name in ("owner", "member", "viewer", "reviewer")}
        users = [
            {"username": "owner", "name": "Test Owner", "role": "owner", "password": self.passwords["owner"]},
            {"username": "member", "name": "Test Maker", "role": "member", "password": self.passwords["member"]},
            {"username": "viewer", "name": "Test Viewer", "role": "viewer", "password": self.passwords["viewer"]},
            {"username": "reviewer", "name": "Test Fraud Reviewer", "role": "admin", "password": self.passwords["reviewer"]},
        ]
        self.env = {"JWT_SECRET": secrets.token_urlsafe(48), "DATA_ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(), "LIPI_BOOTSTRAP_USERS": json.dumps(users), "LIPI_MOCK_PROVIDERS": "true", "OPENAI_MODEL": "test-model"}
        self.saved_env = {key: os.environ.get(key) for key in self.env}
        os.environ.update(self.env)
        self.recognizer = StubRecognizer()
        delegate = BlobStore() if os.getenv("LIPI_TEST_BLOB_MODE", "").lower() == "s3" else None
        self.blobs = MemoryBlobs(delegate)
        self.app = create_app(self.db_url, self.recognizer, self.blobs)
        # Keep unrelated fraud tests stable across wall-clock hours. Dedicated
        # after-hours coverage sets its own business window explicitly.
        with self.app.state.engine.begin() as conn:
            config = json.loads(conn.execute(text("SELECT value FROM settings WHERE key='app'")).scalar_one())
            config["fraud"].update({"business_start_hour": 0, "business_end_hour": 24})
            conn.execute(text("UPDATE settings SET value=:value WHERE key='app'"), {"value": json.dumps(config)})
        self.client = TestClient(self.app)
        self.tokens = {name: self.login(name) for name in self.passwords}

    def tearDown(self):
        self.client.close(); self.app.state.engine.dispose()
        if self.schema_engine and self.test_schema:
            with self.schema_engine.begin() as conn: conn.exec_driver_sql(f'DROP SCHEMA "{self.test_schema}" CASCADE')
            self.schema_engine.dispose()
        for key, value in self.saved_env.items():
            if value is None: os.environ.pop(key, None)
            else: os.environ[key] = value
        self.temp.cleanup()

    def login(self, username: str) -> str:
        response = self.client.post("/api/auth/login", json={"username": username, "password": self.passwords[username]})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["access_token"]

    def headers(self, user="owner") -> dict[str, str]: return {"Authorization": f"Bearer {self.tokens[user]}"}

    def start_kyc(self, user="member") -> str:
        response = self.client.post("/api/kyc/sessions", headers=self.headers(user), json={"purpose": "Synthetic onboarding validation", "language": "ben+eng", "tier": "regular", "consent": True, "device": {"device_id": "synthetic-device-" + secrets.token_urlsafe(8)}})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["id"]

    def test_login_rbac_and_append_only_audit(self):
        self.assertEqual(self.client.get("/api/auth/me", headers=self.headers("member")).status_code, 200)
        self.assertEqual(self.client.get("/api/accounts", headers=self.headers("viewer")).status_code, 403)
        self.assertEqual(self.client.post("/api/backup/export", headers=self.headers("viewer"), json={"passphrase": secrets.token_urlsafe(20)}).status_code, 403)
        with self.app.state.engine.begin() as conn:
            with self.assertRaises(DatabaseError): conn.execute(text("UPDATE audit_log SET detail='changed'"))

    def test_preview_bootstrap_roles_return_expected_landing_permissions(self):
        # These are the exact role values used by the preview bootstrap JSON.
        owner = self.client.get("/api/auth/me", headers=self.headers("owner"))
        member = self.client.get("/api/auth/me", headers=self.headers("member"))
        viewer = self.client.get("/api/auth/me", headers=self.headers("viewer"))
        self.assertEqual([owner.status_code, member.status_code, viewer.status_code], [200, 200, 200])
        owner, member, viewer = (response.json() for response in (owner, member, viewer))
        self.assertEqual([owner["role"], member["role"], viewer["role"]], ["owner", "member", "viewer"])
        self.assertIn("dash.view", owner["permissions"])
        self.assertIn("adm.users", owner["permissions"])
        self.assertIn("fraud.rules", owner["permissions"])
        self.assertIn("dig.view", member["permissions"])
        self.assertNotIn("dash.view", member["permissions"])
        self.assertIn("dash.view", viewer["permissions"])
        self.assertNotIn("adm.users", viewer["permissions"])
        self.assertEqual(self.client.get("/api/settings", headers=self.headers("owner")).status_code, 200)
        owner_assignment = self.client.post("/api/accounts", headers=self.headers("owner"), json={"username": "owner-escalation-probe", "name": "Role probe", "role": "owner", "password": "UniqueProbePass123"})
        self.assertEqual(owner_assignment.status_code, 422)

    def test_overview_is_authenticated_role_scoped_and_excludes_audit_details(self):
        self.assertEqual(self.client.get("/api/overview").status_code, 401)
        with self.app.state.engine.begin() as conn:
            ids = {row._mapping["username"]: row._mapping["id"] for row in conn.execute(text("SELECT username,id FROM accounts")).all()}
            now = int(time.time())
            for owner, suffix in (("owner", "owner"), ("viewer", "viewer")):
                uid = ids[owner]
                conn.execute(text("INSERT INTO documents(id,owner_id,payload,storage_key) VALUES(:id,:uid,'{}',NULL)"), {"id": "overview-doc-" + suffix, "uid": uid})
                conn.execute(text("INSERT INTO recognition_usage(id,at,user_id,mode,model,input_tokens,output_tokens,estimated_cost_usd) VALUES(:id,:at,:uid,:mode,'synthetic',1,1,NULL)"), {"id": "overview-ocr-" + suffix, "at": now, "uid": uid, "mode": "ocr"})
                conn.execute(text("INSERT INTO review_items(id,recognition_id,user_id,field_key,label,value,raw_text,confidence,flags,status,created_at,updated_at) VALUES(:id,:rid,:uid,'name','Name','sealed','sealed','50','[]','open',:at,:at)"), {"id": "overview-review-" + suffix, "rid": "overview-ocr-" + suffix, "uid": uid, "at": now})
                conn.execute(text("INSERT INTO kyc_sessions(id,owner_id,status,tier,consent_json,purpose,device_json,created_at,expires_at,version,legal_hold) VALUES(:id,:uid,:status,'regular','{}','sealed','{}',:at,:expires,1,0)"), {"id": "overview-kyc-" + suffix, "uid": uid, "status": "review" if owner == "owner" else "passed", "at": now, "expires": now + 600})
                _append_audit(conn, {"id": uid, "email": owner + "@private.invalid", "name": owner}, "overview_" + owner + "_event", owner + "@private.invalid")
            conn.execute(text("INSERT INTO recognition_usage(id,at,user_id,mode,model,input_tokens,output_tokens,estimated_cost_usd) VALUES('overview-icr-owner',:at,:uid,'icr','synthetic',1,1,NULL)"), {"at": now, "uid": ids["owner"]})
            conn.execute(text("INSERT INTO fraud_alerts(id,check_id,domain,alert_type,severity,score,decision,status,reasons_json,evidence_json,link_hashes_json,created_by,created_at,updated_at,sla_due) VALUES('overview-fraud-open','overview-check-open','document','tampered_document','high',75,'review','open','[]','[]','[]',:uid,:at,:at,:due)"), {"uid": ids["owner"], "at": now, "due": now + 3600})
            conn.execute(text("INSERT INTO fraud_alerts(id,check_id,domain,alert_type,severity,score,decision,status,reasons_json,evidence_json,link_hashes_json,created_by,disposition,created_at,updated_at,sla_due) VALUES('overview-fraud-closed','overview-check-closed','document','tampered_document','critical',90,'block','closed','[]','[]','[]',:uid,'confirmed',:at,:at,:due)"), {"uid": ids["owner"], "at": now, "due": now + 3600})

        owner = self.client.get("/api/overview", headers=self.headers("owner"))
        self.assertEqual(owner.status_code, 200, owner.text)
        values = owner.json()
        self.assertNotIn("employees", values)
        self.assertEqual((values["documents_scanned"], values["icr_jobs"], values["vault_documents"], values["review_queue_count"]), (3, 1, 2, 2))
        self.assertEqual(values["kyc_sessions_by_status"]["review"], 1)
        self.assertEqual(values["kyc_sessions_by_status"]["passed"], 1)
        self.assertEqual(values["fraud_alerts"], {"open": 1, "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0}})
        self.assertEqual(set(values["recent_activity"][0]), {"at", "event"})
        self.assertEqual(len(values["daily_metrics"]), 14)
        today = values["daily_metrics"][-1]
        self.assertEqual(today["documents_processed"], 3)
        self.assertEqual(today["icr_straight_through"], 1)
        self.assertEqual(today["review_items_created"], 2)
        self.assertEqual(today["kyc_sessions"], 2)
        # The trend series records all created alerts, including the closed
        # fixture; the headline count above is limited to open alerts.
        self.assertEqual(today["fraud_alerts"], 2)
        self.assertNotIn("owner@private.invalid", json.dumps(values))

        viewer = self.client.get("/api/overview", headers=self.headers("viewer"))
        self.assertEqual(viewer.status_code, 200, viewer.text)
        restricted = viewer.json()
        self.assertEqual((restricted["documents_scanned"], restricted["icr_jobs"], restricted["vault_documents"], restricted["review_queue_count"]), (1, 0, 1, 1))
        self.assertIsNone(restricted["fraud_alerts"])
        # Viewer has kyc.report, so aggregate session counts are visible even
        # though the application decision details remain unavailable.
        self.assertEqual(restricted["daily_metrics"][-1]["kyc_sessions"], 2)
        self.assertIsNone(restricted["daily_metrics"][-1]["fraud_alerts"])
        self.assertNotIn("overview_owner_event", {event["event"] for event in restricted["recent_activity"]})
        self.assertNotIn("viewer@private.invalid", json.dumps(restricted))

    def test_overview_empty_database_returns_zero_counts(self):
        result = self.client.get("/api/overview", headers=self.headers("owner"))
        self.assertEqual(result.status_code, 200, result.text)
        values = result.json()
        self.assertEqual(values["documents_scanned"], 0)
        self.assertEqual(values["icr_jobs"], 0)
        self.assertEqual(values["review_queue_count"], 0)
        self.assertEqual(values["vault_documents"], 0)
        self.assertEqual(values["documents_processed_today"], 0)
        self.assertEqual(values["icr_straight_through_today"], 0)
        self.assertEqual(len(values["daily_metrics"]), 14)
        self.assertTrue(all(metric["documents_processed"] == metric["icr_straight_through"] == 0 for metric in values["daily_metrics"]))
        self.assertTrue(all(count == 0 for count in values["kyc_sessions_by_status"].values()))
        self.assertEqual(values["fraud_alerts"]["open"], 0)
        self.assertTrue(all(count == 0 for count in values["fraud_alerts"]["by_severity"].values()))

    def test_overview_vault_series_uses_document_creation_time(self):
        saved = self.client.put("/api/documents/overview-created", headers=self.headers("owner"), json={"name": "Synthetic document"})
        self.assertEqual(saved.status_code, 200, saved.text)
        with self.app.state.engine.connect() as conn:
            created_at = conn.execute(text("SELECT created_at FROM documents WHERE id='overview-created'")).scalar_one()
        self.assertIsNotNone(created_at)
        overview = self.client.get("/api/overview", headers=self.headers("owner")).json()
        self.assertEqual(overview["daily_metrics"][-1]["vault_documents_filed"], 1)

    def test_audit_chain_verifies_and_detects_tampering(self):
        valid = self.client.get("/api/audit/verify", headers=self.headers())
        self.assertEqual(valid.status_code, 200, valid.text); self.assertTrue(valid.json()["valid"]); self.assertGreater(valid.json()["checked_entries"], 0)
        with self.app.state.engine.begin() as conn:
            row = conn.execute(text("SELECT id FROM audit_log ORDER BY sequence_no LIMIT 1")).first()
            conn.exec_driver_sql("DROP TRIGGER audit_no_update")
            conn.execute(text("UPDATE audit_log SET entry_hash=:bad WHERE id=:id"), {"bad": "f" * 64, "id": row._mapping["id"]})
        invalid = self.client.get("/api/audit/verify", headers=self.headers())
        self.assertEqual(invalid.status_code, 200); self.assertFalse(invalid.json()["valid"]); self.assertEqual(invalid.json()["first_invalid_id"], row._mapping["id"])

    def test_legacy_audit_sequence_collision_rechains_and_unique_index(self):
        from sqlalchemy import create_engine
        legacy_path = Path(self.temp.name) / "legacy-audit.sqlite3"
        engine = create_engine(f"sqlite:///{legacy_path}", future=True)
        try:
            with engine.begin() as conn:
                conn.exec_driver_sql("CREATE TABLE audit_log (id VARCHAR PRIMARY KEY, at INTEGER NOT NULL, actor_id VARCHAR, actor_email VARCHAR, actor_name VARCHAR, event VARCHAR NOT NULL, detail TEXT NOT NULL, sequence_no INTEGER UNIQUE)")
                conn.exec_driver_sql("INSERT INTO audit_log VALUES ('legacy-a',1,NULL,NULL,NULL,'old_a','first',2)")
                conn.exec_driver_sql("INSERT INTO audit_log VALUES ('legacy-b',2,NULL,NULL,NULL,'old_b','second',1)")
            _init_db(engine)
            with engine.connect() as conn:
                from backend.app.main import _verify_audit_chain
                verified = _verify_audit_chain(conn)
                rows = conn.execute(text("SELECT sequence_no FROM audit_log ORDER BY sequence_no")).scalars().all()
            self.assertTrue(verified["valid"], verified); self.assertEqual(rows, [1, 2])
            with self.assertRaises(Exception):
                with engine.begin() as conn:
                    conn.execute(text("INSERT INTO audit_log (id,at,event,detail,sequence_no,prev_hash,entry_hash) VALUES ('duplicate',3,'x','x',1,'x','x')"))
        finally:
            engine.dispose()

    def test_signed_off_host_audit_anchor_verifies_and_detects_changes(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from backend.app.audit_anchor import sign_anchor, verify_anchor
        private = Ed25519PrivateKey.generate()
        raw_private = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        raw_public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        private_b64 = base64.urlsafe_b64encode(raw_private).decode().rstrip("=")
        public_b64 = base64.urlsafe_b64encode(raw_public).decode().rstrip("=")
        anchor = sign_anchor(9, "a" * 64, 1234, private_b64)
        self.assertTrue(verify_anchor(anchor, public_b64))
        changed = {**anchor, "last_hash": "b" * 64}
        self.assertFalse(verify_anchor(changed, public_b64))

    def test_access_refresh_rotation_logout_and_persistent_login_limit(self):
        login = self.client.post("/api/auth/login", json={"username": "member", "password": self.passwords["member"]})
        self.assertEqual(login.status_code, 200); tokens = login.json(); self.assertEqual(tokens["expires_in"], 900)
        from backend.app.security import read_token
        claims = read_token(tokens["access_token"]); self.assertTrue(claims.get("jti")); self.assertLessEqual(claims["exp"] - claims["iat"], 900)
        rotated = self.client.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
        self.assertEqual(rotated.status_code, 200, rotated.text); self.assertNotEqual(tokens["refresh_token"], rotated.json()["refresh_token"])
        self.assertEqual(self.client.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code, 401)
        signed_out = self.client.post("/api/auth/logout", headers={"Authorization": "Bearer " + rotated.json()["access_token"]}, json={"refresh_token": rotated.json()["refresh_token"]})
        self.assertEqual(signed_out.status_code, 200)
        self.assertEqual(self.client.get("/api/auth/me", headers={"Authorization": "Bearer " + rotated.json()["access_token"]}).status_code, 401)
        from unittest.mock import patch
        with patch("backend.app.main._now", return_value=1000):
            for _ in range(5):
                response = self.client.post("/api/auth/login", json={"username": "missing-account", "password": "incorrect"})
                self.assertEqual(response.status_code, 401)
            limited_now = self.client.post("/api/auth/login", json={"username": "missing-account", "password": "incorrect"})
            self.assertEqual(limited_now.status_code, 429)
            self.app.state.engine.dispose()
            restarted = create_app(self.db_url, self.recognizer, self.blobs)
            restarted_client = TestClient(restarted)
            try:
                limited = restarted_client.post("/api/auth/login", json={"username": "missing-account", "password": "incorrect"})
                self.assertEqual(limited.status_code, 429, limited.text)
            finally:
                restarted_client.close(); restarted.state.engine.dispose()

    def test_phase_a_policy_denials_rules_and_mock_boundary(self):
        denied = self.client.get("/api/fraud/rules", headers=self.headers("viewer"))
        self.assertEqual(denied.status_code, 403)
        with self.app.state.engine.begin() as conn:
            row = conn.execute(text("SELECT signals_json FROM fraud_checks WHERE user_id=(SELECT id FROM accounts WHERE username='viewer') ORDER BY created_at DESC LIMIT 1")).first()
            self.assertIsNotNone(row)
            self.assertTrue(json.loads(row[0])["role_escalation_attempt"])
            self.assertTrue(conn.execute(text("SELECT 1 FROM audit_log WHERE event='fraud_check' AND actor_id=(SELECT id FROM accounts WHERE username='viewer')")).first())
        reserved = self.client.post("/api/audit", headers=self.headers("viewer"), json={"event": "fraud_alert_disposition", "detail": "forged client event"})
        self.assertEqual(reserved.status_code, 422)
        rules_response = self.client.get("/api/fraud/rules", headers=self.headers())
        rules = rules_response.json()["rules"]
        partial = json.loads(json.dumps(rules)); partial["signals"].pop("role_escalation_attempt")
        missing = self.client.put("/api/fraud/rules", headers=self.headers(), json={"rules": partial})
        self.assertEqual(missing.status_code, 422); self.assertIn("role_escalation_attempt", missing.json()["detail"])
        saved = self.client.put("/api/fraud/rules", headers=self.headers(), json={"rules": rules})
        self.assertEqual(saved.status_code, 200, saved.text)
        sid = self.start_kyc()
        document = self.client.post(f"/api/kyc/sessions/{sid}/document", headers=self.headers("member"), files={"file": ("synthetic.png", synthetic_png(), "image/png")}, data={"document_type": "nid", "side": "front"})
        self.assertEqual(document.status_code, 200, document.text)
        user = self.client.get("/api/auth/me", headers=self.headers()).json()
        with self.app.state.engine.begin() as conn:
            ignored = _record_fraud_check(conn, user, "document", {"signal_from_old_config": True}, [], {}, {})
        self.assertEqual(ignored["decision"], "pass"); self.assertEqual(ignored["matched_signals"], [])
        payload = {"domain": "document", "signals": {"tampered_document": True}}
        accepted_mock = self.client.post("/api/fraud/check", headers=self.headers("reviewer"), json=payload)
        self.assertEqual(accepted_mock.status_code, 200, accepted_mock.text)
        old_mode = os.environ.get("LIPI_MOCK_PROVIDERS")
        try:
            os.environ["LIPI_MOCK_PROVIDERS"] = "false"
            blocked_prod = self.client.post("/api/fraud/check", headers=self.headers("reviewer"), json=payload)
            self.assertEqual(blocked_prod.status_code, 422)
            empty_prod = self.client.post("/api/fraud/check", headers=self.headers("reviewer"), json={"domain": "document"})
            self.assertEqual(empty_prod.status_code, 200, empty_prod.text)
        finally:
            if old_mode is None: os.environ.pop("LIPI_MOCK_PROVIDERS", None)
            else: os.environ["LIPI_MOCK_PROVIDERS"] = old_mode

    def test_face_match_score_is_normalized_as_risk(self):
        self.app.state.face_verifier = ScoreFaceVerifier([94, 40])
        def distinct_image(mark):
            image = Image.open(io.BytesIO(synthetic_png())).convert("RGB")
            image.putpixel((mark, mark), (mark, 10, 200))
            out = io.BytesIO(); image.save(out, "PNG"); return out.getvalue()
        outcomes = []
        for mark, probe in ((11, "good"), (22, "poor")):
            sid = self.start_kyc()
            capture = distinct_image(mark)
            quality = self.client.post(f"/api/kyc/sessions/{sid}/face", headers=self.headers("member"), json={"metrics": {"width": 900, "height": 900, "brightness": 130, "sharpness": 40}, "image": "data:image/png;base64," + base64.b64encode(capture).decode(), "camera_source": "synthetic"})
            self.assertEqual(quality.status_code, 200, quality.text)
            matched = self.client.post(f"/api/kyc/sessions/{sid}/match", headers=self.headers("member"), json={"probe_image": probe, "reference_image": "synthetic-document-photo"})
            self.assertEqual(matched.status_code, 200, matched.text); outcomes.append(matched.json())
        good, poor = outcomes
        self.assertEqual(good["score"], 94); self.assertEqual(good["fraud"]["score"], 0); self.assertEqual(good["fraud"]["decision"], "pass"); self.assertIsNone(good["fraud"]["alert_id"])
        self.assertEqual(good["fraud"]["model_scores"]["face_match_risk"], 0)
        self.assertEqual(poor["score"], 40); self.assertIn(poor["fraud"]["decision"], {"review", "block"}); self.assertIsNotNone(poor["fraud"]["alert_id"])

    def test_refresh_reuse_revokes_family_and_absolute_session_cap(self):
        first = self.client.post("/api/auth/login", json={"username": "member", "password": self.passwords["member"]}).json()
        rotated = self.client.post("/api/auth/refresh", json={"refresh_token": first["refresh_token"]})
        self.assertEqual(rotated.status_code, 200, rotated.text)
        replay = self.client.post("/api/auth/refresh", json={"refresh_token": first["refresh_token"]})
        self.assertEqual(replay.status_code, 401)
        self.assertEqual(self.client.get("/api/auth/me", headers={"Authorization": "Bearer " + rotated.json()["access_token"]}).status_code, 401)
        capped = self.client.post("/api/auth/login", json={"username": "owner", "password": self.passwords["owner"]}).json()
        with self.app.state.engine.begin() as conn:
            digest = hashlib.sha256(capped["refresh_token"].encode()).hexdigest()
            family = conn.execute(text("SELECT family_id FROM refresh_tokens WHERE token_hash=:hash"), {"hash": digest}).first()
            conn.execute(text("UPDATE auth_token_families SET expires_at=1 WHERE id=:id"), {"id": family[0]})
        self.assertEqual(self.client.get("/api/auth/me", headers={"Authorization": "Bearer " + capped["access_token"]}).status_code, 401)
        self.assertEqual(self.client.post("/api/auth/refresh", json={"refresh_token": capped["refresh_token"]}).status_code, 401)

    def test_legacy_role_config_migration_only_adds_fraud_permissions(self):
        with self.app.state.engine.begin() as conn:
            config = json.loads(conn.execute(text("SELECT value FROM settings WHERE key='app'")).scalar_one())
            config["roles"]["member"] = {"name": "Custom Records", "perms": ["emp.view", "custom.permission"]}
            config["roles"]["viewer"] = {"name": "Read Only Custom", "perms": ["docs.view"]}
            conn.execute(text("UPDATE settings SET value=:value WHERE key='app'"), {"value": json.dumps(config)})
        _init_db(self.app.state.engine)
        with self.app.state.engine.begin() as conn:
            migrated = json.loads(conn.execute(text("SELECT value FROM settings WHERE key='app'")).scalar_one())["roles"]
        self.assertEqual(migrated["member"]["name"], "Custom Records")
        self.assertEqual(migrated["member"]["perms"][:2], ["emp.view", "custom.permission"])
        self.assertIn("fraud.check", migrated["member"]["perms"])
        self.assertEqual(migrated["viewer"]["perms"], ["docs.view"])
        self.assertEqual(migrated["viewer"]["name"], "Read Only Custom")

    def test_device_phone_velocity_branch_exemption_and_alert_cooldown(self):
        branch_ids = ["branch-device-a", "branch-device-b"]
        for index, device in enumerate(branch_ids):
            result = self.client.post("/api/fraud/check", headers=self.headers("reviewer"), json={"domain": "identity", "link_values": {"device": "shared-branch-pc", "session": device, "branch_device_exempt": "true"}})
            self.assertEqual(result.status_code, 200, result.text); self.assertEqual(result.json()["decision"], "pass")
        for index in range(6):
            result = self.client.post("/api/fraud/check", headers=self.headers("reviewer"), json={"domain": "identity", "link_values": {"device": "high-velocity-device", "phone": "01700000000", "session": f"automated-session-{index}"}})
            self.assertEqual(result.status_code, 200, result.text)
            if index < 5: self.assertEqual(result.json()["decision"], "pass")
            else:
                self.assertEqual(result.json()["decision"], "block")
                self.assertIn("device_velocity", result.json()["matched_signals"])
                self.assertIn("phone_velocity", result.json()["matched_signals"])
        with self.app.state.engine.begin() as conn:
            cfg = json.loads(conn.execute(text("SELECT value FROM settings WHERE key='app'")).scalar_one())
            cfg["fraud"].update({"bulk_access_threshold": 2, "bulk_access_window_seconds": 300, "bulk_access_cooldown_seconds": 900})
            conn.execute(text("UPDATE settings SET value=:v WHERE key='app'"), {"v": json.dumps(cfg)})
        events = ("client.export", "client.zip", "client.export", "client.zip")
        responses = [self.client.post("/api/audit", headers=self.headers(), json={"event": event, "detail": "synthetic export"}) for event in events]
        self.assertTrue(all(item.status_code == 200 for item in responses))
        with self.app.state.engine.begin() as conn:
            alerts = conn.execute(text("SELECT COUNT(*) FROM fraud_alerts WHERE alert_type='bulk_export_anomaly' AND created_by=(SELECT id FROM accounts WHERE username='owner')")).scalar_one()
        self.assertEqual(alerts, 1)

    def test_branch_device_exemption_comes_from_server_configuration(self):
        with self.app.state.engine.begin() as conn:
            cfg = json.loads(conn.execute(text("SELECT value FROM settings WHERE key='app'")).scalar_one())
            cfg["fraud"]["branch_exempt_device_ids"] = ["trusted-branch-device"]
            conn.execute(text("UPDATE settings SET value=:value WHERE key='app'"), {"value": json.dumps(cfg)})
        trusted = self.client.post("/api/kyc/sessions", headers=self.headers("member"), json={"purpose": "Synthetic branch counter intake", "language": "ben+eng", "tier": "regular", "consent": True, "device": {"device_id": "trusted-branch-device"}})
        spoofed = self.client.post("/api/kyc/sessions", headers=self.headers("member"), json={"purpose": "Synthetic branch counter intake", "language": "ben+eng", "tier": "regular", "consent": True, "device": {"device_id": "untrusted-device", "branch_device_exempt": True}})
        self.assertEqual(trusted.status_code, 200, trusted.text); self.assertEqual(spoofed.status_code, 200, spoofed.text)
        with self.app.state.engine.begin() as conn:
            rows = conn.execute(text("SELECT id,device_json FROM kyc_sessions WHERE id IN (:trusted,:spoofed)"), {"trusted": trusted.json()["id"], "spoofed": spoofed.json()["id"]}).all()
            devices = {row._mapping["id"]: _open_json(row._mapping["device_json"], b"kyc-device:" + row._mapping["id"].encode()) for row in rows}
        self.assertTrue(devices[trusted.json()["id"]]["branch_device_exempt"])
        self.assertFalse(devices[spoofed.json()["id"]]["branch_device_exempt"])

    def test_provider_adapter_contracts_fail_closed_for_document_pad_and_face(self):
        image = synthetic_png(); image_data = "data:image/png;base64," + base64.b64encode(image).decode()
        original_timeout = os.environ.get("BIOMETRIC_PROVIDER_TIMEOUT_SECONDS")
        # Keep enough time for asyncio.to_thread startup on slower CI hosts,
        # while the synthetic slow adapters remain comfortably beyond it.
        os.environ["BIOMETRIC_PROVIDER_TIMEOUT_SECONDS"] = "0.1"
        try:
            for index, adapter in enumerate((None, BrokenDocumentVerifier(), SlowDocumentVerifier(), LowScoreDocumentVerifier())):
                # Use a distinct synthetic identity so duplicate signals do not
                # obscure the provider timeout/error/score being tested.
                self.recognizer.kyc_nid = f"123456789{index}"
                self.recognizer.kyc_mobile = f"0171234567{index}"
                self.app.state.document_verifier = adapter
                sid = self.start_kyc("owner")
                result = self.client.post(f"/api/kyc/sessions/{sid}/document", headers=self.headers("owner"), files={"file": ("synthetic.png", image, "image/png")}, data={"document_type": "nid", "side": "front"})
                self.assertEqual(result.status_code, 200, result.text)
                self.assertEqual(result.json()["status"], "manual_review")
                if isinstance(adapter, SlowDocumentVerifier): self.assertIn("document_provider_timeout", result.json()["flags"])
                if isinstance(adapter, LowScoreDocumentVerifier): self.assertIn("document_provider_low_score", result.json()["flags"])

            for adapter in (None, BrokenPADProvider(), SlowPADProvider(), LowScorePADProvider()):
                self.app.state.pad_provider = adapter
                sid = self.start_kyc("owner")
                challenge = self.client.post(f"/api/kyc/sessions/{sid}/challenge", headers=self.headers("owner")).json()
                result = self.client.post(f"/api/kyc/sessions/{sid}/liveness", headers=self.headers("owner"), json={"challenge_id": challenge["challenge_id"], "nonce": challenge["nonce"]})
                self.assertEqual(result.status_code, 200, result.text)
                self.assertEqual(result.json()["status"], "manual_review")
                if isinstance(adapter, SlowPADProvider): self.assertEqual(result.json()["evidence"]["reason"], "pad_provider_timeout")
                if isinstance(adapter, LowScorePADProvider): self.assertEqual(result.json()["evidence"]["provider_status"], "low_score")

            for index, adapter in enumerate((None, BrokenFaceVerifier(), SlowFaceVerifier(), ScoreFaceVerifier([40]))):
                self.app.state.face_verifier = adapter
                sid = self.start_kyc("owner")
                face_image = "data:image/png;base64," + base64.b64encode(synthetic_png() + bytes([index])).decode()
                quality = self.client.post(f"/api/kyc/sessions/{sid}/face", headers=self.headers("owner"), json={"metrics": {"width": 900, "height": 900, "brightness": 130, "sharpness": 40}, "image": face_image, "camera_source": "synthetic"})
                self.assertEqual(quality.status_code, 200, quality.text)
                result = self.client.post(f"/api/kyc/sessions/{sid}/match", headers=self.headers("owner"), json={"probe_image": "synthetic-probe", "reference_image": "synthetic-reference"})
                if adapter is None:
                    self.assertEqual(result.status_code, 503)
                else:
                    self.assertEqual(result.status_code, 200, result.text); self.assertEqual(result.json()["status"], "manual_review")
                    if isinstance(adapter, SlowFaceVerifier): self.assertEqual(result.json()["reason"], "face_provider_timeout")
        finally:
            if original_timeout is None: os.environ.pop("BIOMETRIC_PROVIDER_TIMEOUT_SECONDS", None)
            else: os.environ["BIOMETRIC_PROVIDER_TIMEOUT_SECONDS"] = original_timeout

    def test_health_fails_closed_when_mock_providers_are_active(self):
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "not_ready"); self.assertFalse(health.json()["production_ready"])
        self.assertTrue(health.json()["mock_providers_active"])

    def test_server_derived_operational_and_synthetic_identity_signals(self):
        from datetime import datetime
        from zoneinfo import ZoneInfo
        night = int(datetime(2025, 1, 1, 2, 0, tzinfo=ZoneInfo("Asia/Dhaka")).timestamp())
        with self.app.state.engine.begin() as conn:
            cfg = json.loads(conn.execute(text("SELECT value FROM settings WHERE key='app'")).scalar_one())
            cfg["fraud"].update({"agent_check_threshold": 1, "branch_check_threshold": 1, "business_start_hour": 8, "business_end_hour": 18})
            conn.execute(text("UPDATE settings SET value=:v WHERE key='app'"), {"v": json.dumps(cfg)})
            owner_id = conn.execute(text("SELECT id FROM accounts WHERE username='owner'")).scalar_one()
            reviewer_id = conn.execute(text("SELECT id FROM accounts WHERE username='reviewer'")).scalar_one()
            conn.execute(text("UPDATE accounts SET payload=:payload WHERE id IN (:a,:b)"), {"payload": json.dumps({"branch_id": "B-1"}), "a": owner_id, "b": reviewer_id})
            after_hours = _derive_operational_fraud_signals(conn, {"id": owner_id, "branch_id": "B-1"}, "dms", {}, night)
            self.assertTrue(after_hours["after_hours_access"])
        actor = self.client.get("/api/auth/me", headers=self.headers("reviewer")).json()
        with self.app.state.engine.begin() as conn:
            _record_fraud_check(conn, actor, "identity", {}, [], {}, {"session": "agent-before"})
            derived = _record_fraud_check(conn, actor, "identity", {}, [], {}, {"session": "agent-after"})
        self.assertIn("agent_anomaly", derived["matched_signals"]); self.assertIn("branch_anomaly", derived["matched_signals"])
        self.recognizer.bad_form = True
        sid = self.start_kyc()
        doc = self.client.post(f"/api/kyc/sessions/{sid}/document", headers=self.headers("member"), files={"file": ("synthetic.png", synthetic_png(), "image/png")}, data={"document_type": "nid", "side": "front"})
        self.assertEqual(doc.status_code, 200, doc.text)
        self.assertIn("synthetic_identity", doc.json()["fraud"]["matched_signals"])
        self.recognizer.bad_form = False

    def test_login_rate_limit_is_per_username_and_ip_with_progressive_delay(self):
        from unittest.mock import patch
        ip_a = TestClient(self.app, client=("192.0.2.10", 4100))
        ip_b = TestClient(self.app, client=("192.0.2.11", 4101))
        try:
            with patch("backend.app.main._now", return_value=1000):
                for _ in range(5):
                    response = ip_a.post("/api/auth/login", json={"username": "member", "password": "wrong"})
                    self.assertEqual(response.status_code, 401)
                delayed = ip_a.post("/api/auth/login", json={"username": "member", "password": "wrong"})
                self.assertEqual(delayed.status_code, 429); self.assertEqual(delayed.headers["retry-after"], "1")
                other_ip = ip_b.post("/api/auth/login", json={"username": "member", "password": self.passwords["member"]})
                self.assertEqual(other_ip.status_code, 200, other_ip.text)
            with patch("backend.app.main._now", return_value=1001):
                next_failure = ip_a.post("/api/auth/login", json={"username": "member", "password": "wrong"})
                self.assertEqual(next_failure.status_code, 401)
            with patch("backend.app.main._now", return_value=1001):
                delayed_again = ip_a.post("/api/auth/login", json={"username": "member", "password": "wrong"})
                self.assertEqual(delayed_again.status_code, 429); self.assertEqual(delayed_again.headers["retry-after"], "2")
        finally:
            ip_a.close(); ip_b.close()

    def test_recognize_mock_response_schema_failure_and_correction_audit(self):
        image = "data:image/png;base64," + base64.b64encode(synthetic_png()).decode()
        response = self.client.post("/api/recognize", headers=self.headers("member"), json={"image": image, "mode": "ocr", "lang": "ben+eng"})
        self.assertEqual(response.status_code, 200, response.text); self.assertIn("বাংলা ১২৩", response.json()["text"])
        self.recognizer.bad_form = True
        form = self.client.post("/api/recognize", headers=self.headers("member"), json={"image": image, "mode": "form", "lang": "ben+eng", "template_id": "loan_application"})
        self.recognizer.bad_form = False
        self.assertEqual(form.status_code, 200, form.text)
        fields = {x["key"]: x for x in form.json()["fields"]}
        self.assertIn("amount_mismatch", fields["amount_figures"]["flags"])
        self.assertEqual(form.json()["fraud"]["decision"], "review")
        self.assertTrue(form.json()["fraud"]["alert_id"])
        self.assertIn("nid_length", fields["nid"]["flags"]); self.assertIn("mobile_length", fields["mobile"]["flags"])
        self.assertIn("stale_date", fields["date"]["flags"])
        queue = self.client.get("/api/reviews", headers=self.headers("member")).json()
        self.assertTrue(queue)
        correction = self.client.post(f"/api/reviews/{queue[0]['id']}/correction", headers=self.headers("member"), json={"corrected_value": "Human reviewed value"})
        self.assertEqual(correction.status_code, 200, correction.text)
        events = self.client.get("/api/audit?limit=100", headers=self.headers()).json()
        self.assertTrue(any(row["event"] == "field_correction" for row in events))
        self.recognizer.invalid = True
        bad = self.client.post("/api/recognize", headers=self.headers("member"), json={"image": image, "mode": "ocr", "lang": "ben"})
        self.assertEqual(bad.status_code, 502)

    def test_kyc_happy_path_duplicate_expiry_mismatch_and_checker(self):
        image = synthetic_png()
        own_sid = self.start_kyc("owner")
        own_decision = self.client.post(f"/api/kyc/sessions/{own_sid}/decision", headers=self.headers("owner"), json={"decision": "approve", "reason": "Owner cannot check this"})
        self.assertEqual(own_decision.status_code, 403)
        with self.app.state.engine.begin() as conn:
            self.assertTrue(conn.execute(text("SELECT 1 FROM fraud_alerts WHERE alert_type='maker_checker_attempt' AND created_by=(SELECT id FROM accounts WHERE username='owner')")).first())
            self.assertTrue(conn.execute(text("SELECT 1 FROM audit_log WHERE event='fraud_check' AND actor_id=(SELECT id FROM accounts WHERE username='owner')")).first())
        sid = self.start_kyc()
        doc = self.client.post(f"/api/kyc/sessions/{sid}/document", headers=self.headers("member"), files={"file": ("synthetic.png", image, "image/png")}, data={"document_type": "nid", "side": "front"})
        self.assertEqual(doc.status_code, 200, doc.text); self.assertEqual(doc.json()["status"], "passed", doc.json())
        duplicate = self.start_kyc()
        dup_doc = self.client.post(f"/api/kyc/sessions/{duplicate}/document", headers=self.headers("member"), files={"file": ("synthetic.png", image, "image/png")}, data={"document_type": "nid", "side": "front"})
        self.assertEqual(dup_doc.status_code, 200); self.assertIn("possible_duplicate_nid", dup_doc.json()["flags"]); self.assertTrue(dup_doc.json()["fraud"]["alert_id"])
        face = self.client.post(f"/api/kyc/sessions/{sid}/face", headers=self.headers("member"), json={"metrics": {"width": 900, "height": 900, "brightness": 130, "sharpness": 40}, "image": "data:image/png;base64," + base64.b64encode(image).decode(), "camera_source": "synthetic"})
        self.assertEqual(face.status_code, 200); self.assertEqual(face.json()["status"], "passed", face.json())
        self.assertTrue(face.json()["image_retained"])
        duplicate_face_sid = self.start_kyc()
        duplicate_face = self.client.post(f"/api/kyc/sessions/{duplicate_face_sid}/face", headers=self.headers("member"), json={"metrics": {"width": 900, "height": 900, "brightness": 130, "sharpness": 40}, "image": "data:image/png;base64," + base64.b64encode(image).decode(), "camera_source": "synthetic"})
        self.assertEqual(duplicate_face.status_code, 200); self.assertEqual(duplicate_face.json()["status"], "manual_review"); self.assertIn("exact_face_capture_reuse", duplicate_face.json()["flags"])
        challenge = self.client.post(f"/api/kyc/sessions/{sid}/challenge", headers=self.headers("member")).json()
        pad = self.client.post(f"/api/kyc/sessions/{sid}/liveness", headers=self.headers("member"), json={"challenge_id": challenge["challenge_id"], "nonce": challenge["nonce"]})
        self.assertEqual(pad.status_code, 200); self.assertEqual(pad.json()["status"], "passed")
        mismatch = self.client.post(f"/api/kyc/sessions/{sid}/match", headers=self.headers("member"), json={"probe_image": "synthetic-face-a", "reference_image": "synthetic-face-b"})
        self.assertEqual(mismatch.status_code, 200); self.assertEqual(mismatch.json()["status"], "manual_review")
        # A different account acts as checker for the member's application.
        decision = self.client.post(f"/api/kyc/sessions/{sid}/decision", headers=self.headers("owner"), json={"decision": "approve", "reason": "Synthetic checks reviewed"})
        self.assertEqual(decision.status_code, 200, decision.text)
        wallet = self.client.post("/api/kyc/wallet/issue", headers=self.headers("owner"), json={"session_id": sid, "expires_at": 2145916800, "issuer": "Synthetic test issuer"})
        self.assertEqual(wallet.status_code, 200, wallet.text)
        wallet_list = self.client.get("/api/wallet", headers=self.headers("member"))
        self.assertEqual(wallet_list.status_code, 200); self.assertTrue(wallet_list.json()[0]["credential"]["photo_ref"])
        photo = self.client.get(f"/api/kyc/wallet/{wallet.json()['id']}/photo", headers=self.headers("member"))
        self.assertEqual(photo.status_code, 200); self.assertEqual(photo.content, image)
        share_password = secrets.token_urlsafe(20)
        share = self.client.post(f"/api/wallet/{wallet.json()['id']}/share", headers=self.headers("member"), json={"consent": True, "password": share_password, "expires_at": int(time.time()) + 86400})
        self.assertEqual(share.status_code, 200)
        shared = self.client.post(f"/api/wallet/share/{share.json()['share_token']}", json={"password": share_password})
        self.assertEqual(shared.status_code, 200); self.assertTrue(shared.json()["photo_data_url"].startswith("data:image/png;base64,"))
        revoked = self.client.post(f"/api/kyc/wallet/{wallet.json()['id']}/revoke", headers=self.headers("member"))
        self.assertEqual(revoked.status_code, 200)
        self.assertEqual(self.client.post(f"/api/wallet/share/{share.json()['share_token']}", json={"password": share_password}).status_code, 404)
        events = self.client.get("/api/audit?limit=100", headers=self.headers()).json()
        self.assertTrue(any(row["event"] == "wallet_photo_view" for row in events)); self.assertTrue(any(row["event"] == "wallet_share_access" for row in events))
        self.assertTrue(self.client.get(f"/api/kyc/sessions/{sid}/evidence", headers=self.headers("owner")).json()["audit"])
        self.recognizer.kyc_expired = True
        expired_sid = self.start_kyc()
        expired = self.client.post(f"/api/kyc/sessions/{expired_sid}/document", headers=self.headers("member"), files={"file": ("synthetic.png", image, "image/png")}, data={"document_type": "passport", "side": "single"})
        self.assertEqual(expired.status_code, 200); self.assertIn("document_expired", expired.json()["flags"]); self.assertEqual(expired.json()["status"], "fail")
        challenge2 = self.client.post(f"/api/kyc/sessions/{expired_sid}/challenge", headers=self.headers("member")).json()
        pad_fail = self.client.post(f"/api/kyc/sessions/{expired_sid}/liveness", headers=self.headers("member"), json={"challenge_id": challenge2["challenge_id"], "nonce": challenge2["nonce"], "mock_result": "fail"})
        self.assertEqual(pad_fail.json()["status"], "fail")
        attack_sid = self.start_kyc()
        challenge3 = self.client.post(f"/api/kyc/sessions/{attack_sid}/challenge", headers=self.headers("member")).json()
        photo_attack = self.client.post(f"/api/kyc/sessions/{attack_sid}/liveness", headers=self.headers("member"), json={"challenge_id": challenge3["challenge_id"], "nonce": challenge3["nonce"], "mock_result": "photo_attack"})
        self.assertEqual(photo_attack.status_code, 200); self.assertEqual(photo_attack.json()["status"], "fail"); self.assertEqual(photo_attack.json()["fraud"]["decision"], "block")
        timed_sid = self.start_kyc()
        with self.app.state.engine.begin() as conn: conn.execute(text("UPDATE kyc_sessions SET expires_at=1 WHERE id=:id"), {"id": timed_sid})
        self.assertEqual(self.client.get(f"/api/kyc/sessions/{timed_sid}", headers=self.headers("member")).json()["status"], "expired")
        events = self.client.get("/api/audit?limit=100", headers=self.headers()).json()
        self.assertTrue(any(row["event"] == "kyc_session_expired" and timed_sid in row["detail"] for row in events))

    def test_configured_kyc_raw_image_retention_sweep(self):
        sid = self.start_kyc("owner"); image = synthetic_png()
        face = self.client.post(f"/api/kyc/sessions/{sid}/face", headers=self.headers("owner"), json={"metrics": {"width": 900, "height": 900, "brightness": 130, "sharpness": 40}, "image": "data:image/png;base64," + base64.b64encode(image).decode(), "camera_source": "synthetic"})
        self.assertEqual(face.status_code, 200, face.text)
        with self.app.state.engine.begin() as conn:
            cfg_row = conn.execute(text("SELECT value FROM settings WHERE key='app'")).first(); cfg = json.loads(cfg_row[0]); cfg["kyc"]["raw_image_retention_days"] = 1
            conn.execute(text("UPDATE settings SET value=:value WHERE key='app'"), {"value": json.dumps(cfg)})
            conn.execute(text("UPDATE kyc_steps SET created_at=1 WHERE session_id=:sid AND step='face_quality'"), {"sid": sid})
        checked_after_commit = []
        def verify_metadata_committed(key):
            with self.app.state.engine.connect() as conn:
                row = conn.execute(text("SELECT id,evidence_json FROM kyc_steps WHERE session_id=:sid AND step='face_quality'"), {"sid": sid}).first()
                evidence = _open_json(row[1], b"kyc-step:" + sid.encode() + b":" + row[0].encode())
                checked_after_commit.append(evidence.get("blob_key") is None and evidence.get("raw_image_deleted"))
        self.blobs.on_delete = verify_metadata_committed
        sweep = self.client.post("/api/kyc/retention/sweep", headers=self.headers())
        self.assertEqual(sweep.status_code, 200, sweep.text); self.assertEqual(sweep.json()["deleted_image_blobs"], 1)
        self.assertEqual(checked_after_commit, [True])
        session = self.client.get(f"/api/kyc/sessions/{sid}", headers=self.headers("owner")).json()
        step = next(item for item in session["steps"] if item["step"] == "face_quality")
        self.assertTrue(step["evidence"]["raw_image_deleted"]); self.assertIsNone(step["evidence"]["blob_key"])
        with self.app.state.engine.begin() as conn:
            self.assertTrue(conn.execute(text("SELECT 1 FROM audit_log WHERE event='kyc_retention_sweep'")).first())

    def test_retention_age_legal_hold_and_corrupt_evidence_fail_closed(self):
        image = synthetic_png(); recent_sid = self.start_kyc("owner")
        recent = self.client.post(f"/api/kyc/sessions/{recent_sid}/face", headers=self.headers("owner"), json={"metrics": {"width": 900, "height": 900, "brightness": 130, "sharpness": 40}, "image": "data:image/png;base64," + base64.b64encode(image).decode(), "camera_source": "synthetic"})
        self.assertEqual(recent.status_code, 200)
        def face_blob_key(sid):
            saved = self.client.get(f"/api/kyc/sessions/{sid}", headers=self.headers("owner")).json()
            return next(step["evidence"]["blob_key"] for step in saved["steps"] if step["step"] == "face_quality")
        recent_key = face_blob_key(recent_sid)
        with self.app.state.engine.begin() as conn:
            cfg = json.loads(conn.execute(text("SELECT value FROM settings WHERE key='app'")).scalar_one()); cfg["kyc"]["raw_image_retention_days"] = 1
            conn.execute(text("UPDATE settings SET value=:v WHERE key='app'"), {"v": json.dumps(cfg)})
        manual_recent = self.client.post(f"/api/kyc/sessions/{recent_sid}/retention-delete", headers=self.headers("owner"))
        self.assertEqual(manual_recent.status_code, 200, manual_recent.text); self.assertEqual(manual_recent.json()["deleted_image_blobs"], 0)
        self.assertIn(recent_key, self.blobs.values)
        held_sid = self.start_kyc("owner")
        held = self.client.post(f"/api/kyc/sessions/{held_sid}/face", headers=self.headers("owner"), json={"metrics": {"width": 900, "height": 900, "brightness": 130, "sharpness": 40}, "image": "data:image/png;base64," + base64.b64encode(image + b"hold").decode(), "camera_source": "synthetic"})
        self.assertEqual(held.status_code, 200, held.text)
        with self.app.state.engine.begin() as conn:
            conn.execute(text("UPDATE kyc_sessions SET legal_hold=1 WHERE id=:sid"), {"sid": held_sid})
            conn.execute(text("UPDATE kyc_steps SET created_at=1 WHERE session_id=:sid AND step='face_quality'"), {"sid": held_sid})
        held_key = face_blob_key(held_sid)
        held_result = self.client.post("/api/kyc/retention/sweep", headers=self.headers())
        self.assertEqual(held_result.status_code, 200, held_result.text); self.assertGreaterEqual(held_result.json()["blocked_legal_hold"], 1)
        self.assertIn(held_key, self.blobs.values)
        broken_sid = self.start_kyc("owner")
        broken = self.client.post(f"/api/kyc/sessions/{broken_sid}/face", headers=self.headers("owner"), json={"metrics": {"width": 900, "height": 900, "brightness": 130, "sharpness": 40}, "image": "data:image/png;base64," + base64.b64encode(image + b"broken").decode(), "camera_source": "synthetic"})
        self.assertEqual(broken.status_code, 200, broken.text)
        broken_key = face_blob_key(broken_sid)
        with self.app.state.engine.begin() as conn:
            conn.execute(text("UPDATE kyc_steps SET evidence_json='unreadable',created_at=1 WHERE session_id=:sid AND step='face_quality'"), {"sid": broken_sid})
        failed = self.client.post("/api/kyc/retention/sweep", headers=self.headers())
        self.assertEqual(failed.status_code, 503); self.assertIn(broken_key, self.blobs.values)

    def test_retention_blob_deletion_failure_is_reported_after_metadata_commit(self):
        sid = self.start_kyc("owner"); image = synthetic_png()
        captured = self.client.post(f"/api/kyc/sessions/{sid}/face", headers=self.headers("owner"), json={"metrics": {"width": 900, "height": 900, "brightness": 130, "sharpness": 40}, "image": "data:image/png;base64," + base64.b64encode(image).decode(), "camera_source": "synthetic"})
        self.assertEqual(captured.status_code, 200)
        session = self.client.get(f"/api/kyc/sessions/{sid}", headers=self.headers("owner")).json()
        face_step = next(step for step in session["steps"] if step["step"] == "face_quality")
        blob_key = face_step["evidence"]["blob_key"]
        with self.app.state.engine.begin() as conn:
            conn.execute(text("UPDATE kyc_steps SET created_at=1 WHERE id=:id"), {"id": face_step["id"]})
        self.blobs.on_delete = lambda _key: (_ for _ in ()).throw(OSError("synthetic blob deletion failure"))
        failure = self.client.post("/api/kyc/retention/sweep", headers=self.headers())
        self.assertEqual(failure.status_code, 503); self.assertIn(blob_key, self.blobs.values)
        with self.app.state.engine.begin() as conn:
            metadata = conn.execute(text("SELECT evidence_json FROM kyc_steps WHERE id=:id"), {"id": face_step["id"]}).scalar_one()
            evidence = _open_json(metadata, b"kyc-step:" + sid.encode() + b":" + face_step["id"].encode())
            self.assertIsNone(evidence["blob_key"]); self.assertTrue(evidence["raw_image_deleted"])
            self.assertTrue(conn.execute(text("SELECT 1 FROM audit_log WHERE event='kyc_retention_delete_failed'")).first())

    def test_fraud_domains_rules_alert_disposition_and_link_analysis(self):
        cases = [
            ("document", "tampered_document", "block", {"nid": "1234567890"}),
            ("identity", "duplicate_nid", "review", {"nid": "1234567890"}),
            ("cheque", "amount_mismatch", "review", {"account": "A-11"}),
            ("biometric", "pad_photo_attack", "block", {"device": "device-z"}),
            ("dms", "bulk_export_anomaly", "review", {"device": "device-z"}),
        ]
        alerts = []
        for domain, signal, expected, links in cases:
            response = self.client.post("/api/fraud/check", headers=self.headers("reviewer"), json={"domain": domain, "signals": {signal: True}, "evidence_refs": ["synthetic-evidence-" + signal], "link_values": links, "model_scores": {"synthetic-model": 12}})
            self.assertEqual(response.status_code, 200, response.text)
            item = response.json(); self.assertEqual(item["decision"], expected); self.assertGreater(item["score"], 0); self.assertTrue(item["evidence_refs"]); self.assertTrue(item["reasons"][0]["en"]); self.assertTrue(item["reasons"][0]["bn"])
            self.assertTrue(item["alert_id"]); alerts.append(item["alert_id"])
        denied = self.client.get("/api/fraud/rules", headers=self.headers("member"))
        self.assertEqual(denied.status_code, 403)
        own = self.client.post(f"/api/fraud/alerts/{alerts[0]}/disposition", headers=self.headers("reviewer"), json={"disposition": "confirmed", "feedback_label": "tamper_confirmed"})
        self.assertEqual(own.status_code, 403)
        with self.app.state.engine.begin() as conn:
            self.assertTrue(conn.execute(text("SELECT 1 FROM fraud_alerts WHERE alert_type='maker_checker_attempt' AND created_by=(SELECT id FROM accounts WHERE username='reviewer')")).first())
        assigned = self.client.post(f"/api/fraud/alerts/{alerts[0]}/assign", headers=self.headers(), json={"assignee_id": self.client.get("/api/auth/me", headers=self.headers("member")).json()["id"]})
        self.assertEqual(assigned.status_code, 200); self.assertEqual(assigned.json()["status"], "investigating")
        false_positive = self.client.post(f"/api/fraud/alerts/{alerts[1]}/disposition", headers=self.headers(), json={"disposition": "false_positive", "feedback_label": "duplicate_not_same_person", "note": "Synthetic reviewer feedback"})
        self.assertEqual(false_positive.status_code, 200); self.assertEqual(false_positive.json()["feedback_label"], "duplicate_not_same_person")
        links = self.client.get(f"/api/fraud/alerts/{alerts[4]}/links", headers=self.headers())
        self.assertEqual(links.status_code, 200); self.assertTrue(any(x["id"] == alerts[3] for x in links.json()["links"]))
        rules = self.client.get("/api/fraud/rules", headers=self.headers()).json(); rules["rules"]["signals"]["amount_mismatch"]["points"] = 60
        saved = self.client.put("/api/fraud/rules", headers=self.headers(), json=rules)
        self.assertEqual(saved.status_code, 200); self.assertEqual(saved.json()["version"], rules["version"] + 1)
        stats = self.client.get("/api/fraud/stats", headers=self.headers()).json()
        self.assertEqual(stats["false_positive_rate"], 1.0); self.assertEqual(stats["confirmed_fraud_rate"], 0.0); self.assertIn("high", stats["by_severity"]); self.assertGreaterEqual(stats["by_domain"]["document"], 1)
        evidence = self.client.get(f"/api/fraud/alerts/{alerts[1]}/evidence", headers=self.headers())
        self.assertEqual(evidence.status_code, 200); self.assertEqual(evidence.json()["format"], "lipi-fraud-evidence-json-v1")
        self.assertNotIn("link_hashes_json", evidence.json()["alert"]); self.assertNotIn("link_hashes_json", evidence.json()["check"])
        pdf = self.client.get(f"/api/fraud/alerts/{alerts[1]}/evidence.pdf", headers=self.headers())
        self.assertEqual(pdf.status_code, 200); self.assertEqual(pdf.headers["content-type"], "application/pdf"); self.assertTrue(pdf.content.startswith(b"%PDF-1.4"))
        events = self.client.get("/api/audit?limit=100", headers=self.headers()).json()
        self.assertTrue(any(x["event"] == "fraud_rules_update" for x in events)); self.assertTrue(any(x["event"] == "fraud_alert_disposition" for x in events))

    def test_backup_restores_security_fraud_and_audit_auxiliary_tables(self):
        self.client.post("/api/auth/login", json={"username": "synthetic-unknown", "password": "wrong"})
        issued = self.client.post("/api/auth/login", json={"username": "owner", "password": self.passwords["owner"]}).json()
        self.client.post("/api/auth/logout", headers={"Authorization": "Bearer " + issued["access_token"]}, json={"refresh_token": issued["refresh_token"]})
        alert = self.client.post("/api/fraud/check", headers=self.headers("reviewer"), json={"domain": "document", "signals": {"tampered_document": True}})
        self.assertEqual(alert.status_code, 200)
        passphrase = secrets.token_urlsafe(24)
        backup = self.client.post("/api/backup/export", headers=self.headers(), json={"passphrase": passphrase})
        self.assertEqual(backup.status_code, 200, backup.text)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        from cryptography.hazmat.primitives import hashes
        salt, nonce, ciphertext = backup.content[8:24], backup.content[24:36], backup.content[36:]
        key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000).derive(passphrase.encode())
        bundle = json.loads(AESGCM(key).decrypt(nonce, ciphertext, b"lipi-backup-v1"))
        required = {"audit_log", "audit_chain_state", "auth_rate_limits", "refresh_tokens", "auth_token_families", "revoked_access_tokens", "fraud_rules", "fraud_checks", "fraud_alerts", "fraud_events"}
        self.assertTrue(required.issubset(bundle)); self.assertTrue(bundle["audit_log"]); self.assertTrue(bundle["revoked_access_tokens"])
        with self.app.state.engine.begin() as conn:
            count_before = int(conn.execute(text("SELECT COUNT(*) FROM audit_log")).scalar_one())
            for table in ("fraud_events", "fraud_alerts", "fraud_checks", "fraud_rules", "auth_rate_limits", "refresh_tokens", "auth_token_families", "revoked_access_tokens"):
                conn.execute(text(f"DELETE FROM {table}"))
        reauthenticated = self.client.post("/api/auth/login", json={"username": "owner", "password": self.passwords["owner"]})
        self.assertEqual(reauthenticated.status_code, 200, reauthenticated.text)
        restore_headers = {"Authorization": "Bearer " + reauthenticated.json()["access_token"]}
        restored = self.client.post("/api/backup/restore", headers=restore_headers, params={"passphrase": passphrase}, files={"file": ("backup.enc", backup.content, "application/octet-stream")})
        self.assertEqual(restored.status_code, 200, restored.text)
        with self.app.state.engine.begin() as conn:
            for table in required - {"audit_log", "audit_chain_state"}:
                self.assertGreater(conn.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one(), 0, table)
            self.assertGreaterEqual(conn.execute(text("SELECT COUNT(*) FROM audit_log")).scalar_one(), count_before)
        verified = self.client.get("/api/audit/verify", headers=self.headers())
        self.assertTrue(verified.json()["valid"], verified.text)

    def test_bulk_download_routes_are_counted_and_alert_is_deduped(self):
        with self.app.state.engine.begin() as conn:
            cfg = json.loads(conn.execute(text("SELECT value FROM settings WHERE key='app'")).scalar_one())
            cfg["fraud"].update({"bulk_access_threshold": 2, "bulk_access_window_seconds": 300, "bulk_access_cooldown_seconds": 900})
            conn.execute(text("UPDATE settings SET value=:value WHERE key='app'"), {"value": json.dumps(cfg)})
        self.client.put("/api/employees/E-export", headers=self.headers(), json={"id": "E-export", "name": "Synthetic export employee"})
        uploaded = self.client.post("/api/employees/E-export/files", headers=self.headers(), data={"category": "Form"}, files={"file": ("export.txt", b"synthetic export", "text/plain")})
        self.assertEqual(uploaded.status_code, 200, uploaded.text); file_id = uploaded.json()["id"]
        for _ in range(4):
            downloaded = self.client.get(f"/api/employees/E-export/files/{file_id}/blob", headers=self.headers())
            self.assertEqual(downloaded.status_code, 200, downloaded.text)
        with self.app.state.engine.begin() as conn:
            alerts = conn.execute(text("SELECT COUNT(*) FROM fraud_alerts WHERE alert_type='bulk_export_anomaly' AND created_by=(SELECT id FROM accounts WHERE username='owner')")).scalar_one()
            counted = conn.execute(text("SELECT COUNT(*) FROM audit_log WHERE actor_id=(SELECT id FROM accounts WHERE username='owner') AND event='employee_file_download'")).scalar_one()
        self.assertEqual(counted, 4); self.assertEqual(alerts, 1)

    def test_backup_restore_roundtrip_employees_files_documents_and_wallet(self):
        employee = self.client.put("/api/employees/E-1", headers=self.headers(), json={"id": "E-1", "name": "Synthetic Employee"})
        self.assertEqual(employee.status_code, 200)
        uploaded = self.client.post("/api/employees/E-1/files", headers=self.headers(), data={"category": "Form"}, files={"file": ("form.txt", b"synthetic employee file", "text/plain")})
        self.assertEqual(uploaded.status_code, 200)
        document = self.client.put("/api/documents/D-1", headers=self.headers(), json={"title": "Synthetic document", "type": "form"})
        self.assertEqual(document.status_code, 200)
        self.assertEqual(self.client.post("/api/documents/D-1/blob", headers=self.headers(), files={"file": ("doc.txt", b"synthetic document blob", "text/plain")}).status_code, 200)
        wallet = self.client.post("/api/wallet", headers=self.headers(), json={"name": "Synthetic User", "nid_ref_masked": "******1234", "verification_level": "simplified", "expires_at": 2145916800, "issuer": "Synthetic", "purpose": "Test backup round trip", "consent": True})
        self.assertEqual(wallet.status_code, 200)
        passphrase = secrets.token_urlsafe(24)
        bundle = self.client.post("/api/backup/export", headers=self.headers(), json={"passphrase": passphrase})
        self.assertEqual(bundle.status_code, 200)
        self.client.delete("/api/employees/E-1", headers=self.headers())
        restored = self.client.post("/api/backup/restore", headers=self.headers(), params={"passphrase": passphrase}, files={"file": ("backup.enc", bundle.content, "application/octet-stream")})
        self.assertEqual(restored.status_code, 200, restored.text)
        self.assertEqual(restored.json()["employees"], 1); self.assertEqual(restored.json()["employee_files"], 1); self.assertEqual(restored.json()["documents"], 1); self.assertEqual(restored.json()["wallet_items"], 1)
        self.assertEqual(self.client.get("/api/employees", headers=self.headers()).json()[0]["name"], "Synthetic Employee")
        self.assertEqual(self.client.get("/api/employees/E-1/files", headers=self.headers()).json()[0]["name"], "form.txt")
        self.assertEqual(self.client.get("/api/documents/D-1/blob", headers=self.headers()).content, b"synthetic document blob")
        self.assertEqual(restored.json()["accounts"], 4)
        self.assertEqual(len(self.client.get("/api/accounts", headers=self.headers()).json()), 4)
        self.assertTrue(all("pw_hash" not in account and "salt" not in account for account in self.client.get("/api/accounts", headers=self.headers()).json()))

    def test_validation_rules_and_openai_responses_mock_transport(self):
        template = {"fields": [{"key": "nid", "label": "NID", "type": "nid"}, {"key": "mobile", "label": "Mobile", "type": "mobile"}, {"key": "date", "label": "Date", "type": "date"}, {"key": "amount_figures", "label": "Figures", "type": "amount_figures"}, {"key": "amount_words", "label": "Words", "type": "amount_words"}]}
        fields = [{"key": "nid", "value": "১২৩", "raw_text": "১২৩", "confidence": 95}, {"key": "mobile", "value": "০১৭১২", "raw_text": "০১৭১২", "confidence": 90}, {"key": "date", "value": "2020-01-01", "raw_text": "2020-01-01", "confidence": 95}, {"key": "amount_figures", "value": "1,000", "raw_text": "1,000", "confidence": 90}, {"key": "amount_words", "value": "two thousand", "raw_text": "two thousand", "confidence": 90}]
        result = validate_fields(fields, template)
        flags = {item["key"]: item["flags"] for item in result}
        self.assertIn("nid_length", flags["nid"]); self.assertIn("mobile_length", flags["mobile"]); self.assertIn("stale_date", flags["date"]); self.assertIn("amount_mismatch", flags["amount_figures"])
        image = "data:image/png;base64," + base64.b64encode(synthetic_png()).decode()
        seen = {}
        async def handler(request):
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json={"output_text": json.dumps({"text": "mock response"}), "usage": {"input_tokens": 4, "output_tokens": 2}})
        old_key, old_model = os.environ.get("OPENAI_API_KEY"), os.environ.get("OPENAI_MODEL")
        try:
            os.environ["OPENAI_API_KEY"] = secrets.token_urlsafe(32); os.environ["OPENAI_MODEL"] = "test-model"
            import asyncio
            data, usage = asyncio.run(OpenAIResponsesRecognizer(httpx.MockTransport(handler)).recognize(image, "ocr", "ben"))
        finally:
            if old_key is None: os.environ.pop("OPENAI_API_KEY", None)
            else: os.environ["OPENAI_API_KEY"] = old_key
            if old_model is None: os.environ.pop("OPENAI_MODEL", None)
            else: os.environ["OPENAI_MODEL"] = old_model
        self.assertEqual(data["text"], "mock response"); self.assertEqual(usage["input_tokens"], 4)
        self.assertTrue(seen["body"]["text"]["format"]["strict"])
        self.assertEqual(seen["body"]["model"], "test-model")


if __name__ == "__main__": unittest.main()

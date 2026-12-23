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
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError

from backend.app.main import create_app, _record_fraud_check, _init_db
from backend.app.recognition import OpenAIResponsesRecognizer, validate_fields
from backend.app.storage import BlobStore


class MemoryBlobs:
    def __init__(self): self.values: dict[str, bytes] = {}
    def put(self, key: str, body: bytes, content_type: str) -> None: self.values[key] = body
    def get(self, key: str) -> bytes | None: return self.values.get(key)
    def delete(self, key: str) -> None: self.values.pop(key, None)


class StubRecognizer:
    def __init__(self): self.invalid = False; self.kyc_expired = False; self.bad_form = False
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
            elif key == "nid": value = "1234567890" if not self.bad_form else "123"
            elif key == "mobile": value = "01712345678" if not self.bad_form else "123"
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


def synthetic_png() -> bytes:
    image = Image.effect_noise((900, 900), 70).convert("RGB")
    draw = ImageDraw.Draw(image)
    for y in range(0, 900, 90): draw.line((0, y, 899, y), fill=(25, 25, 25), width=2)
    out = io.BytesIO(); image.save(out, "PNG"); return out.getvalue()


class LipiApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp.name) / "test.sqlite3")
        self.passwords = {name: secrets.token_urlsafe(20) for name in ("owner", "member", "viewer", "reviewer")}
        users = [
            {"username": "owner", "name": "Test Owner", "role": "superadmin", "password": self.passwords["owner"]},
            {"username": "member", "name": "Test Maker", "role": "member", "password": self.passwords["member"]},
            {"username": "viewer", "name": "Test Viewer", "role": "viewer", "password": self.passwords["viewer"]},
            {"username": "reviewer", "name": "Test Fraud Reviewer", "role": "admin", "password": self.passwords["reviewer"]},
        ]
        self.env = {"JWT_SECRET": secrets.token_urlsafe(48), "DATA_ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(), "LIPI_BOOTSTRAP_USERS": json.dumps(users), "LIPI_MOCK_PROVIDERS": "true", "OPENAI_MODEL": "test-model"}
        self.saved_env = {key: os.environ.get(key) for key in self.env}
        os.environ.update(self.env)
        self.recognizer = StubRecognizer(); self.blobs = MemoryBlobs()
        self.app = create_app(f"sqlite:///{self.db_path}", self.recognizer, self.blobs)
        self.client = TestClient(self.app)
        self.tokens = {name: self.login(name) for name in self.passwords}

    def tearDown(self):
        self.client.close(); self.app.state.engine.dispose()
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

    def test_audit_chain_verifies_and_detects_tampering(self):
        valid = self.client.get("/api/audit/verify", headers=self.headers())
        self.assertEqual(valid.status_code, 200, valid.text); self.assertTrue(valid.json()["valid"]); self.assertGreater(valid.json()["checked_entries"], 0)
        with self.app.state.engine.begin() as conn:
            row = conn.execute(text("SELECT id FROM audit_log ORDER BY sequence_no LIMIT 1")).first()
            conn.exec_driver_sql("DROP TRIGGER audit_no_update")
            conn.execute(text("UPDATE audit_log SET entry_hash=:bad WHERE id=:id"), {"bad": "f" * 64, "id": row._mapping["id"]})
        invalid = self.client.get("/api/audit/verify", headers=self.headers())
        self.assertEqual(invalid.status_code, 200); self.assertFalse(invalid.json()["valid"]); self.assertEqual(invalid.json()["first_invalid_id"], row._mapping["id"])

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
        for _ in range(10):
            response = self.client.post("/api/auth/login", json={"username": "missing-account", "password": "incorrect"})
            self.assertEqual(response.status_code, 401)
        self.app.state.engine.dispose()
        restarted = create_app(f"sqlite:///{self.db_path}", self.recognizer, self.blobs)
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
        sweep = self.client.post("/api/kyc/retention/sweep", headers=self.headers())
        self.assertEqual(sweep.status_code, 200, sweep.text); self.assertEqual(sweep.json()["deleted_image_blobs"], 1)
        session = self.client.get(f"/api/kyc/sessions/{sid}", headers=self.headers("owner")).json()
        step = next(item for item in session["steps"] if item["step"] == "face_quality")
        self.assertTrue(step["evidence"]["raw_image_deleted"]); self.assertIsNone(step["evidence"]["blob_key"])
        with self.app.state.engine.begin() as conn:
            self.assertTrue(conn.execute(text("SELECT 1 FROM audit_log WHERE event='kyc_retention_sweep'")).first())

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
        self.assertEqual(stats["false_positive_rate"], 1.0); self.assertGreaterEqual(stats["by_domain"]["document"], 1)
        evidence = self.client.get(f"/api/fraud/alerts/{alerts[1]}/evidence", headers=self.headers())
        self.assertEqual(evidence.status_code, 200); self.assertEqual(evidence.json()["format"], "lipi-fraud-evidence-json-v1")
        events = self.client.get("/api/audit?limit=100", headers=self.headers()).json()
        self.assertTrue(any(x["event"] == "fraud_rules_update" for x in events)); self.assertTrue(any(x["event"] == "fraud_alert_disposition" for x in events))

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

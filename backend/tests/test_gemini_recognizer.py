"""Gemini preview provider contract tests; all transport responses are mocked."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import tempfile
import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from backend.app.main import create_app
from backend.app.recognition import (
    GeminiRecognizer,
    OpenAIResponsesRecognizer,
    ai_configured,
    ai_model_name,
    default_recognizer,
)


def gemini_response(text: str = "নাম: আমিনা আক্তার") -> httpx.Response:
    return httpx.Response(200, json={
        "choices": [{"message": {"content": json.dumps({"text": text, "lines": [
            {"text": text, "confidence": 73, "is_handwritten": True}
        ]}, ensure_ascii=False)}}],
        "usage": {"prompt_tokens": 31, "completion_tokens": 12},
    })


class GeminiRecognizerTests(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_urlsafe(32)
        self.env = {"GEMINI_API_KEY": self.key, "GEMINI_MODEL": "synthetic-unit-model"}

    def test_chat_completions_schema_image_and_bangla_usage(self):
        captured = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return gemini_response()

        async def call():
            return await GeminiRecognizer(httpx.MockTransport(handler)).recognize(
                "data:image/png;base64,YWJj", "icr", "ben+eng"
            )

        with patch.dict(os.environ, self.env, clear=False):
            value, usage = asyncio.run(call())

        self.assertEqual(len(captured), 1)
        request = captured[0]
        self.assertEqual(request.url.path, "/v1beta/openai/chat/completions")
        self.assertEqual(request.headers["Authorization"], f"Bearer {self.key}")
        body = json.loads(request.content)
        self.assertEqual(body["model"], "synthetic-unit-model")
        self.assertEqual(body["response_format"]["type"], "json_schema")
        self.assertTrue(body["response_format"]["json_schema"]["strict"])
        image_part = body["messages"][0]["content"][1]
        self.assertEqual(image_part["type"], "image_url")
        self.assertEqual(image_part["image_url"]["url"], "data:image/png;base64,YWJj")
        self.assertIn("Bangla and English", body["messages"][0]["content"][0]["text"])
        self.assertEqual(value["text"], "নাম: আমিনা আক্তার")
        self.assertEqual(usage, {"input_tokens": 31, "output_tokens": 12})

    def test_429_retries_once_then_returns_response(self):
        calls = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(429, json={"error": "rate limited"}) if len(calls) == 1 else gemini_response()

        async def call():
            return await GeminiRecognizer(httpx.MockTransport(handler)).recognize(
                "data:image/png;base64,YWJj", "ocr", "ben"
            )

        with patch.dict(os.environ, self.env, clear=False):
            value, _usage = asyncio.run(call())
        self.assertEqual(len(calls), 2)
        self.assertIn("আমিনা", value["text"])

    def test_non_retryable_failure_raises_runtime_error_once(self):
        calls = []

        def handler(_request: httpx.Request) -> httpx.Response:
            calls.append(True)
            return httpx.Response(400, json={"error": "invalid request"})

        async def call():
            return await GeminiRecognizer(httpx.MockTransport(handler)).recognize(
                "data:image/png;base64,YWJj", "ocr", "eng"
            )

        with patch.dict(os.environ, self.env, clear=False):
            with self.assertRaisesRegex(RuntimeError, "Recognition provider request failed"):
                asyncio.run(call())
        self.assertEqual(len(calls), 1)

    def test_default_recognizer_requires_both_gemini_environment_values(self):
        for env, expected in (
            ({"GEMINI_API_KEY": self.key, "GEMINI_MODEL": "synthetic-unit-model"}, GeminiRecognizer),
            ({"GEMINI_API_KEY": self.key}, OpenAIResponsesRecognizer),
            ({"GEMINI_MODEL": "synthetic-unit-model"}, OpenAIResponsesRecognizer),
            ({}, OpenAIResponsesRecognizer),
        ):
            with self.subTest(env_keys=sorted(env)), patch.dict(os.environ, env, clear=True):
                self.assertIsInstance(default_recognizer(), expected)

    def test_health_reports_configured_gemini_model(self):
        env = {
            **self.env,
            "JWT_SECRET": secrets.token_urlsafe(32),
            "DATA_ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
            "LIPI_BOOTSTRAP_USERS": "[]",
            "LIPI_MOCK_PROVIDERS": "true",
        }
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, env, clear=False):
            app = create_app(f"sqlite:///{temp}/health.sqlite3", recognizer=OpenAIResponsesRecognizer())
            with TestClient(app) as client:
                result = client.get("/api/health")
            app.state.engine.dispose()
            self.assertTrue(ai_configured())
            self.assertEqual(ai_model_name(), "synthetic-unit-model")
            self.assertEqual(result.status_code, 200)
            self.assertTrue(result.json()["ai_configured"])
            self.assertEqual(result.json()["model"], "synthetic-unit-model")


if __name__ == "__main__":
    unittest.main()

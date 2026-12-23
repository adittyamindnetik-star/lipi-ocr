"""Local browser-test app with deterministic synthetic recognition responses."""
from __future__ import annotations

from typing import Any

from backend.app.main import create_app


class BrowserRecognizer:
    async def recognize(self, image: str, mode: str, lang: str, template: dict[str, Any] | None = None):
        text = "Name: Amina Akter\nNID: 1234567890\nMobile: 01712345678"
        if mode == "ocr":
            return {"text": text}, {"input_tokens": 0, "output_tokens": 0}
        if mode == "icr":
            line = "Name: Amina Akter"
            return {"text": line, "lines": [{"text": line, "confidence": 42, "is_handwritten": True}]}, {"input_tokens": 0, "output_tokens": 0}
        fields = []
        for definition in (template or {}).get("fields", []):
            key, kind = definition["key"], definition["type"]
            value = {
                "name": "Amina Akter", "name_bn": "আমিনা আক্তার", "name_en": "Amina Akter",
                "nid": "123", "mobile": "123", "amount_figures": "1000", "amount_words": "two thousand",
                "date": "2020-01-01", "dob": "1990-01-02", "expiry": "2035-01-01", "address": "Dhaka",
            }.get(key, "Synthetic value")
            if kind == "checkbox": value = "yes"
            fields.append({"key": key, "value": value, "raw_text": value, "confidence": 42, "zone": None})
        return {"fields": fields}, {"input_tokens": 0, "output_tokens": 0}


app = create_app(recognizer=BrowserRecognizer())

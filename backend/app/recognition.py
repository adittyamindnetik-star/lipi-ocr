"""Recognition abstraction and application validation for OCR, ICR and forms."""
from __future__ import annotations

import base64
import os
import re
import time
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any, Protocol

import httpx


class Recognizer(Protocol):
    async def recognize(self, image: str, mode: str, lang: str, template: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, int]]: ...


def image_bytes(image: str) -> tuple[bytes, str]:
    content_type = "image/jpeg"
    data = image.strip()
    if data.startswith("data:"):
        header, sep, data = data.partition(",")
        if not sep or ";base64" not in header:
            raise ValueError("Image must be base64 encoded")
        content_type = header[5:].split(";", 1)[0].lower()
    if content_type not in {"image/jpeg", "image/png", "image/webp"}:
        raise ValueError("Use a JPEG, PNG or WebP image")
    try:
        raw = base64.b64decode(data, validate=True)
    except Exception as exc:
        raise ValueError("Image data is not valid base64") from exc
    if not raw:
        raise ValueError("Image is empty")
    max_bytes = int(os.getenv("MAX_IMAGE_BYTES", str(10 * 1024 * 1024)))
    if len(raw) > max_bytes:
        raise ValueError(f"Image exceeds the {max_bytes // (1024 * 1024)} MB limit")
    return raw, content_type


def output_schema(mode: str, template: dict[str, Any] | None) -> dict[str, Any]:
    if mode == "ocr":
        return {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False}
    if mode == "icr":
        return {"type": "object", "properties": {
            "text": {"type": "string"},
            "lines": {"type": "array", "items": {"type": "object", "properties": {
                "text": {"type": "string"}, "confidence": {"type": "number", "minimum": 0, "maximum": 100}, "is_handwritten": {"type": "boolean"}},
                "required": ["text", "confidence", "is_handwritten"], "additionalProperties": False}},
        }, "required": ["text", "lines"], "additionalProperties": False}
    if mode == "form" and template:
        keys = [field["key"] for field in template["fields"]]
        return {"type": "object", "properties": {
            "fields": {"type": "array", "items": {"type": "object", "properties": {
                "key": {"type": "string", "enum": keys}, "value": {"type": "string"},
                "confidence": {"type": "number", "minimum": 0, "maximum": 100}, "raw_text": {"type": "string"},
                "zone": {"anyOf": [{"type": "array", "items": {"type": "number"}, "minItems": 4, "maxItems": 4}, {"type": "null"}]},
            }, "required": ["key", "value", "confidence", "raw_text", "zone"], "additionalProperties": False},
            "minItems": len(keys), "maxItems": len(keys)},
        }, "required": ["fields"], "additionalProperties": False}
    raise ValueError("Invalid recognition mode or missing template")


def prompt_for(mode: str, lang: str, template: dict[str, Any] | None) -> str:
    language = {"ben": "Bangla", "eng": "English", "ben+eng": "Bangla and English"}[lang]
    common = (f"Read the image in {language}. Preserve Bangla in Unicode Bengali script (not Bijoy), preserve Bangla digits, "
              "spelling, punctuation, line breaks and table structure. Never translate, infer, normalize or silently repair text. "
              "Use an empty string for unreadable text and represent uncertainty in confidence.")
    if mode == "ocr":
        return common + " Return the full transcription in the text property. Represent tables as markdown."
    if mode == "icr":
        return common + " Transcribe handwritten and printed text. Return one item per visual line. Confidence is your reported estimate from 0 to 100; do not present it as measured accuracy."
    fields = template["fields"] if template else []
    descriptions = [{"key": f["key"], "label": f["label"], "type": f["type"], "zone": f.get("zone")} for f in fields]
    return common + " This is a banking form. Fill only the supplied field keys. Copy what is visible, never guess. Use null for a zone when you cannot locate the field. Return the full raw text visible in each field as raw_text. Field definitions: " + str(descriptions)


def _extract_text(response: dict[str, Any]) -> str:
    if isinstance(response.get("output_text"), str):
        return response["output_text"]
    for item in response.get("output", []):
        for part in item.get("content", []):
            if part.get("type") == "output_text" and isinstance(part.get("text"), str):
                return part["text"]
    raise ValueError("OpenAI response did not contain structured text")


class OpenAIResponsesRecognizer:
    """Calls the Responses API; the model is selected only through OPENAI_MODEL."""
    def __init__(self, transport: httpx.AsyncBaseTransport | None = None):
        self.transport = transport

    async def recognize(self, image: str, mode: str, lang: str, template: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, int]]:
        key = os.getenv("OPENAI_API_KEY", "")
        model = os.getenv("OPENAI_MODEL", "")
        if not key or not model:
            raise RuntimeError("OpenAI recognition is not configured")
        raw, content_type = image_bytes(image)
        schema = output_schema(mode, template)
        data = base64.b64encode(raw).decode("ascii")
        payload = {"model": model, "store": False, "input": [{"role": "user", "content": [
            {"type": "input_text", "text": prompt_for(mode, lang, template)},
            {"type": "input_image", "image_url": f"data:{content_type};base64,{data}", "detail": "high"},
        ]}], "text": {"format": {"type": "json_schema", "name": f"lipi_{mode}", "strict": True, "schema": schema}}}
        timeout = float(os.getenv("OPENAI_TIMEOUT_SECONDS", "45"))
        last_error: Exception | None = None
        async with httpx.AsyncClient(timeout=timeout, transport=self.transport) as client:
            for attempt in range(2):
                try:
                    result = await client.post("https://api.openai.com/v1/responses", headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, json=payload)
                    if result.status_code == 429 or result.status_code >= 500:
                        if attempt == 0:
                            await __import__("asyncio").sleep(0.25)
                            continue
                    result.raise_for_status()
                    body = result.json()
                    parsed = __import__("json").loads(_extract_text(body))
                    usage = body.get("usage") or {}
                    return parsed, {"input_tokens": int(usage.get("input_tokens", 0)), "output_tokens": int(usage.get("output_tokens", 0))}
                except (httpx.HTTPStatusError, httpx.TimeoutException, httpx.TransportError) as exc:
                    last_error = exc
                    response = getattr(exc, "response", None)
                    retryable = response is None or response.status_code == 429 or response.status_code >= 500
                    if attempt == 0 and retryable:
                        await __import__("asyncio").sleep(0.25)
                        continue
                    break
        raise RuntimeError("Recognition provider request failed") from last_error


_DIGITS = str.maketrans("০১২৩৪৫৬৭৮৯", "0123456789")
_EN_UNITS = {"zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
             "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
             "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}
_BN_WORDS = {"শূন্য": 0, "এক": 1, "দুই": 2, "তিন": 3, "চার": 4, "পাঁচ": 5, "ছয়": 6, "ছয়": 6, "সাত": 7, "আট": 8, "নয়": 9, "নয়": 9,
             "দশ": 10, "এগারো": 11, "বারো": 12, "তেরো": 13, "চৌদ্দ": 14, "পনেরো": 15, "ষোলো": 16, "সতেরো": 17, "আঠারো": 18, "উনিশ": 19,
             "বিশ": 20, "একুশ": 21, "বাইশ": 22, "তেইশ": 23, "চব্বিশ": 24, "পঁচিশ": 25, "ছাব্বিশ": 26, "সাতাশ": 27, "আটাশ": 28, "ঊনত্রিশ": 29,
             "ত্রিশ": 30, "চল্লিশ": 40, "পঞ্চাশ": 50, "ষাট": 60, "সত্তর": 70, "আশি": 80, "নব্বই": 90, "শত": 100, "একশ": 100}


def number_words(text: str) -> int | None:
    value = text.translate(_DIGITS).lower().replace(",", " ")
    value = re.sub(r"\b(taka|tk|only|and|৳|bdt)\b", " ", value)
    tokens = re.findall(r"[a-z]+|[ঀ-৿]+|\d+", value)
    if not tokens:
        return None
    total = current = 0
    recognized = 0
    scales = {"hundred": 100, "thousand": 1000, "হাজার": 1000, "lakh": 100000, "lac": 100000, "লাখ": 100000, "লক্ষ": 100000, "crore": 10000000, "কোটি": 10000000}
    for token in tokens:
        if token.isdigit():
            current += int(token); recognized += 1
        elif token in _EN_UNITS:
            current += _EN_UNITS[token]; recognized += 1
        elif token in _BN_WORDS:
            current += _BN_WORDS[token]; recognized += 1
        elif token in scales:
            scale = scales[token]; recognized += 1
            if scale == 100:
                current = max(1, current) * scale
            else:
                total += max(1, current) * scale; current = 0
    if recognized == 0:
        return None
    return total + current


def _figure(text: str) -> Decimal | None:
    value = text.translate(_DIGITS)
    value = re.sub(r"[^0-9.]", "", value)
    if not value or value.count(".") > 1:
        return None
    try:
        return Decimal(value).quantize(Decimal("0.01"))
    except InvalidOperation:
        return None


def validate_fields(fields: list[dict[str, Any]], template: dict[str, Any], today: date | None = None) -> list[dict[str, Any]]:
    definitions = {f["key"]: f for f in template["fields"]}
    now = today or date.today()
    cleaned: list[dict[str, Any]] = []
    for item in fields:
        key = item.get("key")
        definition = definitions.get(key)
        if not definition:
            continue
        value = str(item.get("value") or "")
        raw = str(item.get("raw_text") or "")
        confidence = max(0.0, min(100.0, float(item.get("confidence") or 0)))
        flags: list[str] = []
        kind = definition["type"]
        digits = value.translate(_DIGITS)
        if kind == "digits" and not re.fullmatch(r"\d+", re.sub(r"\s", "", digits)):
            flags.append("digits_only")
        if kind == "nid":
            clean = re.sub(r"\D", "", digits)
            if len(clean) not in {10, 13, 17}:
                flags.append("nid_length")
        if kind == "mobile":
            clean = re.sub(r"\D", "", digits)
            if len(clean) != 11:
                flags.append("mobile_length")
        if kind == "date":
            parsed = None
            for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%Y/%m/%d", "%d.%m.%Y"):
                try:
                    parsed = datetime.strptime(digits.strip(), fmt).date(); break
                except ValueError:
                    pass
            if parsed is None:
                flags.append("date_unparsed")
            elif key == "expiry" and parsed < now:
                flags.append("stale_date")
            elif key not in {"dob", "expiry"} and parsed < now:
                flags.append("stale_date")
            elif key not in {"dob", "expiry"} and parsed > now:
                flags.append("post_dated")
        if kind == "amount_figures" and value and _figure(value) is None:
            flags.append("amount_figures_unparsed")
        if confidence < 70:
            flags.append("low_confidence")
        cleaned.append({"key": key, "label": definition["label"], "type": kind, "value": value, "confidence": confidence,
                        "confidence_source": "model_reported", "raw_text": raw, "zone": item.get("zone") or definition.get("zone"), "flags": flags})
    by_key = {field["key"]: field for field in cleaned}
    figures = [f for f in template["fields"] if f["type"] == "amount_figures"]
    words = [f for f in template["fields"] if f["type"] == "amount_words"]
    for figure_def in figures:
        for words_def in words:
            figure = by_key.get(figure_def["key"]); word = by_key.get(words_def["key"])
            if not figure or not word or not figure["value"] or not word["value"]:
                continue
            parsed_figure, parsed_words = _figure(figure["value"]), number_words(word["value"])
            if parsed_words is None:
                word["flags"].append("amount_words_unparsed")
            elif parsed_figure is not None and parsed_figure != Decimal(parsed_words).quantize(Decimal("0.01")):
                figure["flags"].append("amount_mismatch"); word["flags"].append("amount_mismatch")
    return cleaned


class GeminiRecognizer:
    """Calls Gemini through its OpenAI-compatible Chat Completions endpoint.

    Preview/POC use only with synthetic documents: the free tier may use
    submitted data to improve Google products. Pilot/production stays
    on-premise per policy; this provider must not receive client documents.
    Model is selected only through GEMINI_MODEL.
    """
    def __init__(self, transport: httpx.AsyncBaseTransport | None = None):
        self.transport = transport

    async def recognize(self, image: str, mode: str, lang: str, template: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, int]]:
        key = os.getenv("GEMINI_API_KEY", "")
        model = os.getenv("GEMINI_MODEL", "")
        if not key or not model:
            raise RuntimeError("Gemini recognition is not configured")
        raw, content_type = image_bytes(image)
        schema = output_schema(mode, template)
        data = base64.b64encode(raw).decode("ascii")
        payload = {"model": model, "messages": [{"role": "user", "content": [
            {"type": "text", "text": prompt_for(mode, lang, template)},
            {"type": "image_url", "image_url": {"url": f"data:{content_type};base64,{data}"}},
        ]}], "response_format": {"type": "json_schema", "json_schema": {"name": f"minddms_{mode}", "strict": True, "schema": schema}}}
        timeout = float(os.getenv("GEMINI_TIMEOUT_SECONDS", "60"))
        last_error: Exception | None = None
        async with httpx.AsyncClient(timeout=timeout, transport=self.transport) as client:
            for attempt in range(2):
                try:
                    result = await client.post(
                        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, json=payload)
                    if result.status_code == 429 or result.status_code >= 500:
                        if attempt == 0:
                            await __import__("asyncio").sleep(0.5)
                            continue
                    result.raise_for_status()
                    body = result.json()
                    text = body["choices"][0]["message"]["content"]
                    parsed = __import__("json").loads(text)
                    usage = body.get("usage") or {}
                    return parsed, {"input_tokens": int(usage.get("prompt_tokens", 0)), "output_tokens": int(usage.get("completion_tokens", 0))}
                except (httpx.HTTPStatusError, httpx.TimeoutException, httpx.TransportError, KeyError, IndexError, ValueError) as exc:
                    last_error = exc
                    response = getattr(exc, "response", None)
                    retryable = response is None or response.status_code == 429 or response.status_code >= 500
                    if attempt == 0 and retryable:
                        await __import__("asyncio").sleep(0.5)
                        continue
                    break
        raise RuntimeError("Recognition provider request failed") from last_error


def default_recognizer() -> Recognizer:
    """Gemini (preview POC) when configured, otherwise OpenAI."""
    if os.getenv("GEMINI_API_KEY") and os.getenv("GEMINI_MODEL"):
        return GeminiRecognizer()
    return OpenAIResponsesRecognizer()


def ai_configured() -> bool:
    return bool((os.getenv("GEMINI_API_KEY") and os.getenv("GEMINI_MODEL")) or (os.getenv("OPENAI_API_KEY") and os.getenv("OPENAI_MODEL")))


def ai_model_name() -> str:
    if os.getenv("GEMINI_API_KEY") and os.getenv("GEMINI_MODEL"):
        return os.getenv("GEMINI_MODEL", "")
    return os.getenv("OPENAI_MODEL", "") or "Not configured"

"""Evaluate a consented labelled OCR/ICR set; the bundled set is synthetic only."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

from backend.app.recognition import OpenAIResponsesRecognizer

LABEL_ALIASES = {
    "name": "name", "applicant name": "name", "নাম": "name", "আবেদনকারীর নাম": "name",
    "nid": "nid", "national id": "nid", "জাতীয় পরিচয়পত্র": "nid", "জাতীয় পরিচয়পত্র": "nid",
    "mobile": "mobile", "phone": "mobile", "মোবাইল": "mobile", "ফোন": "mobile",
    "date": "date", "তারিখ": "date",
}


def normalize(value: Any) -> str:
    value = unicodedata.normalize("NFC", str(value or "")).strip()
    value = value.translate(str.maketrans("০১২৩৪৫৬৭৮৯", "0123456789"))
    return re.sub(r"\s+", " ", value).casefold()


def parse_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in str(text or "").splitlines():
        if ":" not in line and "：" not in line:
            continue
        label, value = re.split(r"[:：]", line, maxsplit=1)
        key = LABEL_ALIASES.get(normalize(label))
        if key and value.strip():
            fields[key] = value.strip()
    return fields


def field_report(cases: list[dict[str, Any]], predictions: list[dict[str, str]]) -> dict[str, dict[str, float | int]]:
    keys = sorted({key for case in cases for key in case["truth_fields"]} | {key for item in predictions for key in item})
    report: dict[str, dict[str, float | int]] = {}
    for key in keys:
        tp = fp = fn = support = 0
        for case, prediction in zip(cases, predictions):
            truth = case["truth_fields"].get(key)
            guessed = prediction.get(key)
            if truth is not None:
                support += 1
                if guessed is not None and normalize(guessed) == normalize(truth):
                    tp += 1
                else:
                    fn += 1
                    if guessed is not None:
                        fp += 1
            elif guessed is not None:
                fp += 1
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        report[key] = {"support": support, "exact_matches": tp, "false_positives": fp, "false_negatives": fn, "precision": precision, "recall": recall}
    return report


def load_cases(path: Path) -> list[dict[str, Any]]:
    cases = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not cases:
        raise ValueError("Labelled set is empty")
    for case in cases:
        if not all(key in case for key in ("id", "mode", "lang", "input_style", "image", "truth_fields")):
            raise ValueError("Each row needs id, mode, lang, input_style, image and truth_fields")
        if case["mode"] not in {"ocr", "icr", "form"} or case["lang"] not in {"ben", "eng", "ben+eng"}:
            raise ValueError(f"Unsupported mode/language in {case.get('id')}")
        if not isinstance(case["truth_fields"], dict) or not case["truth_fields"]:
            raise ValueError(f"truth_fields must be a non-empty object in {case.get('id')}")
    return cases


async def run_cases(path: Path, cases: list[dict[str, Any]], recognizer: Any | None, provider_name: str) -> tuple[list[dict[str, str]], dict[str, Any]]:
    predictions = []
    if recognizer is None:
        predictions = [{} for _ in cases]
        return predictions, {"provider": "mock-empty-output", "calls": 0}
    calls = 0
    for case in cases:
        image_path = (path.parent / case["image"]).resolve()
        if not image_path.is_relative_to(path.parent.resolve()):
            raise ValueError("Image paths must stay inside the labelled-set directory")
        payload = image_path.read_bytes()
        suffix = image_path.suffix.lower()
        mime = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}.get(suffix)
        if not mime:
            raise ValueError(f"Unsupported image type: {suffix}")
        import base64
        image = f"data:{mime};base64," + base64.b64encode(payload).decode("ascii")
        raw, _usage = await recognizer.recognize(image, case["mode"], case["lang"], case.get("template"))
        calls += 1
        if case["mode"] == "icr":
            text = "\n".join(str(line.get("text", "")) for line in raw.get("lines", []))
        else:
            text = str(raw.get("text", ""))
        found = parse_fields(text)
        if case["mode"] == "form":
            found.update({str(item["key"]): str(item.get("value", "")) for item in raw.get("fields", [])})
        predictions.append(found)
    return predictions, {"provider": provider_name, "calls": calls}


def main() -> int:
    parser = argparse.ArgumentParser(description="Field-level OCR/ICR labelled-set evaluation")
    parser.add_argument("--dataset", default="backend/poc/labelled_set.jsonl")
    parser.add_argument("--dataset-kind", choices=("synthetic", "consented-real"), default="synthetic")
    args = parser.parse_args()
    dataset_path = Path(args.dataset).resolve()
    cases = load_cases(dataset_path)
    api_key = os.getenv("OPENAI_API_KEY", "")
    if api_key:
        if not os.getenv("OPENAI_MODEL"):
            print("OPENAI_MODEL must be configured when OPENAI_API_KEY is set", file=sys.stderr)
            return 2
        recognizer = OpenAIResponsesRecognizer()
        provider_name = "OpenAI Responses API"
    else:
        recognizer = None
        provider_name = "mock-empty-output"
    predictions, provider = asyncio.run(run_cases(dataset_path, cases, recognizer, provider_name))
    report = field_report(cases, predictions)
    print(f"Provider: {provider['provider']} (calls={provider['calls']})")
    print(f"Labelled cases: {len(cases)}; styles: {', '.join(sorted({case['input_style'] for case in cases}))}")
    print("Field-level exact match metrics (these are dataset-specific, not a general accuracy claim):")
    for key, result in report.items():
        print(f"{key}: support={result['support']} precision={result['precision']:.3f} recall={result['recall']:.3f} exact={result['exact_matches']}")
    if args.dataset_kind == "synthetic":
        print("Real Bangla/English handwriting accuracy: UNMEASURED (synthetic set only)")
    else:
        print("Consented labelled-set metrics ran; provenance/consent and representativeness remain operator-attested.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

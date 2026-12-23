"""Score a labelled OCR/ICR set; bundled images and labels are synthetic only."""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import re
import shlex
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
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
            truth_nonblank = truth is not None and normalize(truth) != ""
            guessed_nonblank = guessed is not None and normalize(guessed) != ""
            if truth_nonblank:
                support += 1
                if guessed_nonblank and normalize(guessed) == normalize(truth):
                    tp += 1
                else:
                    fn += 1
                    if guessed_nonblank:
                        fp += 1
            elif guessed_nonblank:
                fp += 1
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        report[key] = {"support": support, "exact_matches": tp, "false_positives": fp, "false_negatives": fn, "precision": precision, "recall": recall}
    return report


def character_error_rate(expected: str, observed: str) -> float:
    """Unicode NFC character error rate, using edit distance / expected chars."""
    expected = unicodedata.normalize("NFC", str(expected or ""))
    observed = unicodedata.normalize("NFC", str(observed or ""))
    if not expected:
        return 0.0 if not observed else 1.0
    previous = list(range(len(observed) + 1))
    for i, expected_char in enumerate(expected, start=1):
        current = [i]
        for j, observed_char in enumerate(observed, start=1):
            current.append(min(current[-1] + 1, previous[j] + 1, previous[j - 1] + (expected_char != observed_char)))
        previous = current
    return previous[-1] / len(expected)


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
        if not isinstance(case.get("expected_text", ""), str):
            raise ValueError(f"expected_text must be text in {case.get('id')}")
    return cases


def _validate_local_endpoint(endpoint: str) -> str:
    parsed = urlparse(endpoint)
    if parsed.scheme != "http" or parsed.hostname not in {"localhost", "127.0.0.1", "::1"} or not parsed.port:
        raise ValueError("LIPI_LOCAL_ICR_ENDPOINT must be an http://localhost:<port>/... URL")
    return endpoint


def _raw_result(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RuntimeError("Local ICR engine returned a non-object JSON response")
    if isinstance(value.get("result"), dict):
        value = value["result"]
    return value


def invoke_local_command(command: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    argv = shlex.split(command)
    if not argv:
        raise ValueError("LIPI_LOCAL_ICR_COMMAND is empty")
    completed = subprocess.run(argv, input=json.dumps(payload, ensure_ascii=False), text=True,
                               capture_output=True, timeout=timeout, check=False)
    if completed.returncode != 0:
        raise RuntimeError(f"Local ICR command exited with status {completed.returncode}")
    try:
        return _raw_result(json.loads(completed.stdout))
    except (json.JSONDecodeError, TypeError) as exc:
        raise RuntimeError("Local ICR command must write one JSON object to stdout") from exc


async def invoke_local_endpoint(endpoint: str, payload: dict[str, Any], timeout: float,
                                transport: httpx.AsyncBaseTransport | None = None) -> dict[str, Any]:
    endpoint = _validate_local_endpoint(endpoint)
    async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
        response = await client.post(endpoint, json=payload)
        response.raise_for_status()
        try:
            return _raw_result(response.json())
        except (ValueError, TypeError) as exc:
            raise RuntimeError("Local ICR endpoint must return one JSON object") from exc


def _prediction_text(raw: dict[str, Any], mode: str) -> str:
    if mode == "icr":
        return "\n".join(str(line.get("text", "")) for line in raw.get("lines", []) if isinstance(line, dict))
    if raw.get("text") is not None:
        return str(raw.get("text", ""))
    if mode == "form":
        return "\n".join(str(field.get("raw_text", "")) for field in raw.get("fields", []) if isinstance(field, dict))
    return ""


def _prediction_fields(raw: dict[str, Any], mode: str) -> dict[str, str]:
    text = _prediction_text(raw, mode)
    found = parse_fields(text)
    if mode == "form":
        for item in raw.get("fields", []):
            if isinstance(item, dict) and item.get("key") is not None:
                found[str(item["key"])] = str(item.get("value", ""))
    return found


def _result_flags(raw: dict[str, Any]) -> set[str]:
    flags = set(str(flag) for flag in raw.get("flags", []) if isinstance(flag, str))
    for field in raw.get("fields", []):
        if isinstance(field, dict):
            flags.update(str(flag) for flag in field.get("flags", []) if isinstance(flag, str))
    if isinstance(raw.get("fraud"), dict):
        flags.update(str(reason) for reason in raw["fraud"].get("reasons", []) if isinstance(reason, str))
    return flags


async def run_cases(path: Path, cases: list[dict[str, Any]], recognizer: Any | None, provider_name: str,
                    local_command: str | None = None, local_endpoint: str | None = None,
                    local_timeout: float = 120.0) -> tuple[list[dict[str, str]], dict[str, Any], list[str], list[set[str]]]:
    predictions: list[dict[str, str]] = []
    transcriptions: list[str] = []
    all_flags: list[set[str]] = []
    started = time.perf_counter()
    if not any((recognizer is not None, local_command, local_endpoint)):
        empty = [{} for _ in cases]
        return empty, {"provider": "mock-empty-output", "calls": 0, "seconds": 0.0}, [""] * len(cases), [set() for _ in cases]

    for case in cases:
        image_path = (path.parent / case["image"]).resolve()
        if not image_path.is_relative_to(path.parent.resolve()):
            raise ValueError("Image paths must stay inside the labelled-set directory")
        image_bytes = image_path.read_bytes()
        suffix = image_path.suffix.lower()
        mime = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}.get(suffix)
        if not mime:
            raise ValueError(f"Unsupported image type: {suffix}")
        image = f"data:{mime};base64," + base64.b64encode(image_bytes).decode("ascii")
        payload = {"image_path": str(image_path), "image": image, "mode": case["mode"], "lang": case["lang"],
                   "template_id": case.get("template_id"), "template": case.get("template")}
        if local_command:
            raw = await asyncio.to_thread(invoke_local_command, local_command, payload, local_timeout)
        elif local_endpoint:
            raw = await invoke_local_endpoint(local_endpoint, payload, local_timeout)
        else:
            raw, _usage = await recognizer.recognize(image, case["mode"], case["lang"], case.get("template"))
        predictions.append(_prediction_fields(raw, case["mode"]))
        transcriptions.append(_prediction_text(raw, case["mode"]))
        all_flags.append(_result_flags(raw))
    elapsed = time.perf_counter() - started
    return predictions, {"provider": provider_name, "calls": len(cases), "seconds": elapsed}, transcriptions, all_flags


def _amount_flag_rate(cases: list[dict[str, Any]], flags: list[set[str]]) -> tuple[int, int]:
    applicable = flagged = 0
    for case, result_flags in zip(cases, flags):
        truth = case["truth_fields"]
        if normalize(truth.get("amount_figures", "")) and normalize(truth.get("amount_words", "")):
            applicable += 1
            if "amount_mismatch" in result_flags:
                flagged += 1
    return flagged, applicable


def main() -> int:
    parser = argparse.ArgumentParser(description="Field-level OCR/ICR labelled-set evaluation")
    parser.add_argument("--dataset", default="backend/poc/labelled_set.jsonl")
    parser.add_argument("--dataset-kind", choices=("synthetic", "consented-real"), default="synthetic")
    args = parser.parse_args()
    dataset_path = Path(args.dataset).resolve()
    cases = load_cases(dataset_path)
    local_command = os.getenv("LIPI_LOCAL_ICR_COMMAND", "").strip() or None
    local_endpoint = os.getenv("LIPI_LOCAL_ICR_ENDPOINT", "").strip() or None
    if local_command and local_endpoint:
        print("Set only one of LIPI_LOCAL_ICR_COMMAND or LIPI_LOCAL_ICR_ENDPOINT", file=sys.stderr)
        return 2
    timeout = float(os.getenv("LIPI_LOCAL_ICR_TIMEOUT_SECONDS", "120"))
    recognizer = None
    if local_command:
        provider_name = "local command"
    elif local_endpoint:
        try:
            local_endpoint = _validate_local_endpoint(local_endpoint)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        provider_name = "localhost HTTP endpoint"
    elif os.getenv("OPENAI_API_KEY"):
        if not os.getenv("OPENAI_MODEL"):
            print("OPENAI_MODEL must be configured when OPENAI_API_KEY is set", file=sys.stderr)
            return 2
        recognizer = OpenAIResponsesRecognizer()
        provider_name = "OpenAI Responses API"
    else:
        provider_name = "mock-empty-output"
    predictions, provider, transcriptions, flags = asyncio.run(
        run_cases(dataset_path, cases, recognizer, provider_name, local_command, local_endpoint, timeout))
    report = field_report(cases, predictions)
    support = sum(int(row["support"]) for row in report.values())
    exact = sum(int(row["exact_matches"]) for row in report.values())
    known_text_cases = [(case.get("expected_text", ""), transcript) for case, transcript in zip(cases, transcriptions) if case.get("expected_text")]
    cer = (sum(character_error_rate(expected, observed) for expected, observed in known_text_cases) / len(known_text_cases)) if known_text_cases else None
    blank_total = blank_predicted = 0
    for case, prediction in zip(cases, predictions):
        for key, truth in case["truth_fields"].items():
            if normalize(truth) == "":
                blank_total += 1
                if normalize(prediction.get(key, "")):
                    blank_predicted += 1
    mismatch_count, amount_cases = _amount_flag_rate(cases, flags)
    elapsed = float(provider["seconds"])
    print(f"Provider: {provider['provider']} (calls={provider['calls']})")
    print(f"Labelled cases: {len(cases)}; styles: {', '.join(sorted({case['input_style'] for case in cases}))}")
    print("Synthetic-set measurements only; these are not general accuracy claims.")
    print(f"Field exact match: {100 * exact / support:.2f}% ({exact}/{support})" if support else "Field exact match: n/a (no nonblank labelled fields)")
    print(f"Character error rate: {100 * cer:.2f}% across {len(known_text_cases)} labelled texts" if cer is not None else "Character error rate: n/a (no expected_text labels)")
    print(f"Hallucination rate on blank fields: {100 * blank_predicted / blank_total:.2f}% ({blank_predicted}/{blank_total})" if blank_total else "Hallucination rate on blank fields: n/a (no blank fields labelled)")
    print(f"Amount-mismatch flag rate: {100 * mismatch_count / amount_cases:.2f}% ({mismatch_count}/{amount_cases})" if amount_cases else "Amount-mismatch flag rate: n/a (no amount forms in this set)")
    print(f"Seconds per form: {elapsed / len(cases):.3f}" if cases else "Seconds per form: n/a")
    print("Field-level precision/recall:")
    for key, result in report.items():
        print(f"{key}: support={result['support']} precision={result['precision']:.3f} recall={result['recall']:.3f}")
    if args.dataset_kind == "synthetic":
        print("Real Bangla/English handwriting accuracy: UNMEASURED (synthetic set only)")
    else:
        print("Consented labelled-set metrics ran; provenance/consent and representativeness remain operator-attested.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

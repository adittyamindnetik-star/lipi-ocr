from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

import httpx

from backend.tools.accuracy_poc import (
    _amount_flag_rate,
    character_error_rate,
    field_report,
    invoke_local_command,
    invoke_local_endpoint,
    load_cases,
    parse_fields,
)


class AccuracyPocTests(unittest.TestCase):
    def test_field_metrics_count_blank_ground_truth_as_hallucination_candidate(self):
        cases = [
            {"truth_fields": {"name": "আমিনা আক্তার", "nid": "1234567890", "address": ""}},
            {"truth_fields": {"name": "Amina Akter", "nid": "1234567890", "address": ""}},
        ]
        predictions = [{"name": "আমিনা আক্তার", "nid": "1234567890", "address": "fabricated"}, {"name": "Different", "mobile": "01700000000"}]
        report = field_report(cases, predictions)
        self.assertEqual(report["name"]["precision"], 0.5)
        self.assertEqual(report["name"]["recall"], 0.5)
        self.assertEqual(report["nid"]["recall"], 0.5)
        self.assertEqual(report["mobile"]["false_positives"], 1)
        self.assertEqual(report["address"]["false_positives"], 1)

    def test_character_error_rate_uses_unicode_characters(self):
        self.assertEqual(character_error_rate("বাংলা", "বাংলা"), 0)
        self.assertAlmostEqual(character_error_rate("abc", "axc"), 1 / 3)
        self.assertEqual(character_error_rate("", "x"), 1)

    def test_amount_mismatch_flag_rate_counts_only_forms_with_both_amount_labels(self):
        cases = [
            {"truth_fields": {"amount_figures": "100", "amount_words": "one hundred"}},
            {"truth_fields": {"amount_figures": "", "amount_words": ""}},
        ]
        flagged, total = _amount_flag_rate(cases, [{"amount_mismatch"}, set()])
        self.assertEqual((flagged, total), (1, 1))

    def test_local_command_receives_one_json_request_and_returns_json_result(self):
        with tempfile.TemporaryDirectory() as temp:
            script = Path(temp) / "engine.py"
            script.write_text("import json,sys; r=json.load(sys.stdin); print(json.dumps({'text':'নাম: আমিনা আক্তার','echo_mode':r['mode']},ensure_ascii=False))", encoding="utf-8")
            result = invoke_local_command(f"{sys.executable} {script}", {"mode": "icr"}, 5)
        self.assertEqual(result["echo_mode"], "icr")
        self.assertIn("আমিনা", result["text"])

    def test_local_endpoint_is_loopback_only_and_transport_is_mocked(self):
        with self.assertRaisesRegex(ValueError, "localhost"):
            asyncio.run(invoke_local_endpoint("http://example.com:8000/recognize", {}, 1))
        captured = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured.append(json.loads(request.content))
            return httpx.Response(200, json={"result": {"text": "নাম: আমিনা আক্তার"}})

        value = asyncio.run(invoke_local_endpoint("http://localhost:8891/recognize", {"mode": "icr"}, 1, httpx.MockTransport(handler)))
        self.assertEqual(value["text"], "নাম: আমিনা আক্তার")
        self.assertEqual(captured, [{"mode": "icr"}])

    def test_bundled_labels_cover_five_synthetic_printed_and_handwriting_examples(self):
        cases = load_cases(Path("backend/poc/labelled_set.jsonl"))
        styles = {case["input_style"] for case in cases}
        self.assertEqual(len(cases), 5)
        self.assertTrue({"printed", "synthetic-handwriting-simulation", "printed-form"}.issubset(styles))
        self.assertTrue(all(case["expected_text"] and case["expected_text_scope"] for case in cases))
        self.assertEqual(parse_fields("নাম: আমিনা আক্তার\nমোবাইল: ০১৭১২৩৪৫৬৭৮"), {"name": "আমিনা আক্তার", "mobile": "০১৭১২৩৪৫৬৭৮"})


if __name__ == "__main__":
    unittest.main()

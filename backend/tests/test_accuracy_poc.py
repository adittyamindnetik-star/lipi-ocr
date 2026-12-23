from __future__ import annotations

import unittest
from pathlib import Path

from backend.tools.accuracy_poc import field_report, load_cases, parse_fields


class AccuracyPocTests(unittest.TestCase):
    def test_field_metrics_are_exact_and_show_missing_and_extra_values(self):
        cases = [
            {"truth_fields": {"name": "আমিনা আক্তার", "nid": "1234567890"}},
            {"truth_fields": {"name": "Amina Akter", "nid": "1234567890"}},
        ]
        predictions = [{"name": "আমিনা আক্তার", "nid": "1234567890"}, {"name": "Different", "mobile": "01700000000"}]
        report = field_report(cases, predictions)
        self.assertEqual(report["name"]["precision"], 0.5); self.assertEqual(report["name"]["recall"], 0.5)
        self.assertEqual(report["nid"]["recall"], 0.5); self.assertEqual(report["mobile"]["false_positives"], 1)

    def test_bundled_labels_cover_printed_and_handwriting_targets_and_parse_bangla_fields(self):
        cases = load_cases(Path("backend/poc/labelled_set.jsonl"))
        styles = {case["input_style"] for case in cases}
        self.assertTrue({"printed", "synthetic-handwriting-simulation", "printed-form"}.issubset(styles))
        self.assertEqual(parse_fields("নাম: আমিনা আক্তার\nমোবাইল: ০১৭১২৩৪৫৬৭৮"), {"name": "আমিনা আক্তার", "mobile": "০১৭১২৩৪৫৬৭৮"})


if __name__ == "__main__": unittest.main()

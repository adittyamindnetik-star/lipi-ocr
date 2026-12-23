"""Static regression checks for production-hidden development data controls."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class FrontendContractTests(unittest.TestCase):
    def test_demo_copy_is_opt_in_and_empty_state_is_production_neutral(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn("const LIPI_DEV_MODE=window.LIPI_DEV_MODE===true;", html)
        self.assertIn("$('#demo').classList.toggle('hide',!LIPI_DEV_MODE)", html)
        self.assertIn("$('#dpDemo').classList.toggle('hide',!LIPI_DEV_MODE)", html)
        self.assertIn("async function loadDemo(n=4000){if(!LIPI_DEV_MODE)return 0;", html)
        self.assertNotIn("load the demo data from the dashboard", html)

"""Static regression checks for production-hidden development data controls."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class FrontendContractTests(unittest.TestCase):
    def test_development_data_is_opt_in_and_overview_uses_dms_metrics(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn("const LIPI_DEV_MODE=window.LIPI_DEV_MODE===true;", html)
        self.assertIn("$('#demo').classList.toggle('hide',!LIPI_DEV_MODE)", html)
        self.assertIn("async function loadDemo(n=4000){if(!LIPI_DEV_MODE)return 0;", html)
        self.assertNotIn("load the demo data from the dashboard", html)
        overview = html.split('<section id="v-overview"', 1)[1].split('<section id="v-review"', 1)[0]
        self.assertNotIn("sample", overview.lower())
        self.assertNotIn("employee", overview.lower())
        self.assertIn("api('/overview')", html)
        self.assertIn("id=\"dmsLive\"", overview)
        self.assertIn("items need a person", html)
        self.assertIn("ICR straight through", html)
        self.assertIn("daily_metrics", html)
        self.assertIn("id=\"dmsActionTitle\"", html)
        self.assertIn("#v-overview .kpis{grid-template-columns:repeat(3,minmax(0,1fr))", html)
        self.assertNotIn("Workforce overview", html)
        self.assertNotIn("Employee distribution", html)
        self.assertNotIn("dpsl", html.lower())
        self.assertNotIn('"Inter"', html)
        self.assertIn('--font-sans:"Manrope"', html)

    def test_login_template_has_no_prefilled_username_or_password(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        login = html.split("function renderLogin(state,email)", 1)[1].split("async function doLogin", 1)[0]
        self.assertIn('name="email" autocomplete="username"', login)
        self.assertIn("pwField('pw','Password','current-password')", login)
        self.assertNotIn('value="', login)

    def test_ocr_kyc_and_fraud_screens_keep_api_and_review_contracts(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        studio = html.split('<section id="v-scan"', 1)[1].split('<section id="v-identity"', 1)[0]
        self.assertIn('value="handwritten"', studio)
        self.assertIn('value="banking-form"', studio)
        self.assertIn('id="templateSelect"', studio)
        self.assertIn('Gemini Mind AI', studio)
        self.assertIn("api('/recognize'", html)
        self.assertIn("amount-mismatch", html)
        self.assertIn("amount figures and words differ", html.lower())
        self.assertIn("/kyc/sessions/", html)
        self.assertIn("/fraud/alerts/", html)
        self.assertIn("/fraud/rules", html)
        self.assertIn("esc(r.bn)", html)
        self.assertIn("max-width:760px", html)

    def test_workforce_and_all_dms_pages_remain_in_navigation(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        navigation = html.split('<aside class="sidebar snav"', 1)[1].split('</aside>', 1)[0]
        for title in (
            "Overview", "Employees", "Review center", "Employee documents",
            "OCR / ICR studio", "Digital KYC Engine", "Fraud Detection Engine",
            "Document vault", "All documents", "Analytics", "Users &amp; access",
            "Settings", "Audit trail",
        ):
            self.assertIn(title, navigation)
        for page_id in ("v-review", "v-employees", "v-vault", "v-history", "v-admin"):
            self.assertIn(f'id="{page_id}"', html)

    def test_global_theme_brand_and_single_breadcrumb(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="themeToggle"', html)
        self.assertIn("localStorage.getItem('minddms.theme')", html)
        self.assertIn("localStorage.setItem('minddms.theme',next)", html)
        self.assertIn("function crumbs(h,top){const el=$('#crumbs');if(el)el.innerHTML='<b>Mind DMS</b>'}", html)
        self.assertIn("--sidebar-width:280px", html)
        self.assertIn("#0B1026", html)
        self.assertIn("--brand-gradient:linear-gradient(100deg,#1169F3,#7C3AED 60%,#C11DFF)", html)
        self.assertIn(":root[data-theme=dark]", html)
        self.assertNotIn("#A92E0C", html)
        self.assertNotIn("#e0a030", html.lower())
        self.assertNotIn("254,78,32", html)
        self.assertNotIn("Noto Sans Bengali", html)
        self.assertNotIn("ui-monospace", html)
        self.assertNotIn("Georgia,serif", html)
        self.assertIn('--font-sans:"Manrope",sans-serif', html)
        self.assertIn('class="btn hide" id="demo"', html)
        self.assertIn('class="btn hide" id="auDemo"', html)

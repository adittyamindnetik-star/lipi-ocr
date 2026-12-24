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

    def test_landing_waits_for_loaded_server_permissions(self):
        import json
        import shutil
        import subprocess

        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("minddms-landed", html)
        start = html.split("async function startSession", 1)[1].split("async function watchAcct", 1)[0]
        self.assertIn("me=await api('/auth/me')", start)
        self.assertLess(start.index("me=await api('/auth/me')"), start.index("location.replace('#'+landing)"))
        self.assertIn("await startSession(a,result.access_token", html)
        self.assertIn("await startSession(result.user,result.access_token", html)
        self.assertIn("location.replace('#'+landingHashFor(me));route()", html)

        self.assertIsNotNone(shutil.which("node"), "Node is required for the frontend landing contract")
        helper = html.split("function landingHashFor(user){", 1)[1].split("\nfunction defaultHash", 1)[0]
        source = "const RPERM={overview:'dash.view',scan:'dig.view',identity:'bio.verify',fraud:'fraud.view',history:'dig.view',employees:'emp.view',review:'emp.view',vault:'docs.view','admin-overview':'adm.analytics','admin-audit':'adm.audit'};const LANDING_ORDER=['overview','scan','identity','fraud','history','employees','review','vault','admin-overview','admin-audit'];\nfunction landingHashFor(user){" + helper + "\n(async()=>{const pendingMe=Promise.resolve({role:'owner',permissions:['dash.view','adm.users','fraud.rules']});const early={role:'owner',permissions:[]};const before=landingHashFor(early);const ownerLoaded=landingHashFor(await pendingMe);const member=landingHashFor({role:'member',permissions:['dig.view']});const viewer=landingHashFor({role:'viewer',permissions:['dash.view','emp.view','dig.view']});process.stdout.write(JSON.stringify({before,ownerLoaded,member,viewer}))})()"
        result = subprocess.run(["node", "-e", source], check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(result.stdout), {"before": "none", "ownerLoaded": "overview", "member": "scan", "viewer": "overview"})

    def test_preview_v31_glass_design_and_mobile_dock_are_wired(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn("Mind DMS app Preview V3.1", html)
        self.assertIn("--v31-glass:", html)
        self.assertIn("backdrop-filter:blur(16px)", html)
        self.assertIn("backdrop-filter:blur(24px) saturate(155%)", html)
        self.assertIn("@keyframes v31-kpi-enter", html)
        self.assertIn("function replayOverviewKpis()", html)
        self.assertIn("replayOverviewKpis();renderOverview()", html)
        self.assertIn("@media(prefers-reduced-motion:reduce)", html)
        self.assertIn("background:#0B1438", html)
        self.assertIn("linear-gradient(112deg,#1169F3 0%,#7C3AED 70%", html)
        self.assertIn('<nav class="mobile-dock" aria-label="Main navigation">', html)
        self.assertIn('id="mobileMore"', html)
        self.assertIn("@media(max-width:767px)", html)
        self.assertIn("$$('.mobile-dock [data-go]')", html)
        self.assertIn("api('/overview')", html)
        # Confidence is reported on a score scale; decorative percentage claims are absent.
        for old_label in ("Model-reported ${Number(x.confidence||0).toFixed(0)}%", "${cp}% complete", "false positive rate", "confidence ${cfg.thr}%"):
            self.assertNotIn(old_label, html)
        for orange_tone in ("#fff4e0", "#fefce8", "#fef3c7", "#ffd6c7", "#fffcfa", "#ffb020"):
            self.assertNotIn(orange_tone, html.lower())

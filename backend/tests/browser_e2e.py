"""Headless UI evidence run with synthetic users, providers and documents only."""
from __future__ import annotations

import base64
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from PIL import Image
try:
    from playwright.sync_api import sync_playwright
except ImportError as exc:  # Browser tooling is an optional test dependency.
    sync_playwright = None
    PLAYWRIGHT_IMPORT_ERROR = str(exc)
else:
    PLAYWRIGHT_IMPORT_ERROR = None


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs" / "evidence" / "browser"


def reserve_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_server(url: str, process: subprocess.Popen, server_log: Path) -> None:
    deadline = time.time() + 30
    while time.time() < deadline:
        if process.poll() is not None:
            raise RuntimeError("browser test server exited during startup")
        try:
            with urllib.request.urlopen(url + "/api/health", timeout=1) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("browser test server did not become ready; inspect the local temporary server log")


def save_screenshot(page, name: str) -> None:
    page.screenshot(path=str(EVIDENCE / name), full_page=True, animations="disabled")


def run() -> dict:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    if sync_playwright is None:
        blocked = {"status": "blocked", "reason": "Playwright Python package is not installed", "detail": PLAYWRIGHT_IMPORT_ERROR}
        (EVIDENCE / "browser-blocked.json").write_text(json.dumps(blocked, indent=2) + "\n", encoding="utf-8")
        return blocked
    with tempfile.TemporaryDirectory(prefix="lipi-browser-") as temp_dir:
        temp = Path(temp_dir)
        passwords = {name: secrets.token_urlsafe(24) for name in ("owner", "member", "viewer")}
        bootstrap = [
            {"username": "owner", "name": "Synthetic Owner", "role": "superadmin", "password": passwords["owner"]},
            {"username": "member", "name": "Synthetic Member", "role": "member", "password": passwords["member"]},
            {"username": "viewer", "name": "Synthetic Viewer", "role": "viewer", "password": passwords["viewer"]},
        ]
        port = reserve_port(); url = f"http://127.0.0.1:{port}"
        env = os.environ.copy()
        env.update({
            "DATABASE_URL": f"sqlite:///{temp / 'browser.sqlite3'}",
            "BLOB_DIR": str(temp / "blobs"),
            "JWT_SECRET": secrets.token_urlsafe(48),
            "DATA_ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
            "LIPI_BOOTSTRAP_USERS": json.dumps(bootstrap),
            "LIPI_MOCK_PROVIDERS": "true",
            "LIPI_SERVE_FRONTEND": "true",
            "OPENAI_API_KEY": "browser-test-only-" + secrets.token_urlsafe(32),
            "OPENAI_MODEL": "browser-stub",
            "PYTHONPATH": str(ROOT),
        })
        server_log = temp / "server.log"
        with server_log.open("w", encoding="utf-8") as log:
            process = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.tests.browser_app:app", "--host", "127.0.0.1", "--port", str(port)], cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            wait_for_server(url, process, server_log)
            standard_image = ROOT / "backend/poc/images/printed-eng.png"
            hand_image = ROOT / "backend/poc/images/handwritten-eng.png"
            blank_image = temp / "blank.png"
            Image.new("RGB", (900, 560), "white").save(blank_image)
            console_errors: list[str] = []
            page_errors: list[str] = []
            blocked_external: list[str] = []
            results: dict[str, object] = {"steps": [], "viewports": []}

            with sync_playwright() as playwright:
                try:
                    browser = playwright.chromium.launch(headless=True, args=["--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream", "--no-sandbox"])
                except Exception as exc:
                    blocked = {"status": "blocked", "reason": "Playwright Chromium executable is unavailable", "detail": str(exc)}
                    (EVIDENCE / "browser-blocked.json").write_text(json.dumps(blocked, indent=2) + "\n", encoding="utf-8")
                    return blocked
                context = browser.new_context(viewport={"width": 1440, "height": 1050}, permissions=["camera"])
                page = context.new_page(); page.set_default_timeout(30000)

                def network_policy(route):
                    host = route.request.url.split("/", 3)[2].split(":", 1)[0].lower()
                    if host in {"127.0.0.1", "localhost"}:
                        route.continue_()
                    else:
                        blocked_external.append(route.request.url.split("?", 1)[0])
                        route.abort("blockedbyclient")

                page.route("**/*", network_policy)
                page.on("console", lambda message: console_errors.append(message.text) if message.type == "error" else None)
                page.on("pageerror", lambda error: page_errors.append(str(error)))

                def do_login(username: str) -> None:
                    page.goto(url)
                    page.locator("#lf input[name=email]").fill(username)
                    page.locator("#lf input[name=pw]").fill(passwords[username])
                    page.locator("#lf button[type=submit]").click()
                    page.locator("#meBtn").wait_for(state="visible")
                    page.wait_for_timeout(250)

                def do_signout() -> None:
                    page.locator("#meBtn").click()
                    page.locator("#soBtn").click()
                    page.locator("#lf").wait_for(state="visible")

                # Owner role and on-device OCR.
                do_login("owner")
                results["steps"].append("owner login")
                save_screenshot(page, "01-owner-dashboard.png")
                page.locator('#snav [data-go="scan"]').click()
                page.locator('#segLang [data-v="eng"]').click()
                page.locator('#segEngine [data-v="tess"]').click()
                page.locator("#fileIn").set_input_files(str(standard_image))
                page.wait_for_function("document.querySelector('#queue .st.ok')", timeout=120000)
                standard_text = page.locator("#txt").input_value()
                if not standard_text.strip():
                    raise AssertionError("Standard Tesseract completed with empty text")
                results["steps"].append("OCR Standard completed with local assets")
                save_screenshot(page, "02-standard-ocr.png")

                # Smart fallback is forced with a blank page; the test recognizer returns a labelled stub response.
                page.locator("#clearQ").click()
                page.locator('#segEngine [data-v="auto"]').click()
                page.locator("#fileIn").set_input_files(str(blank_image))
                page.wait_for_function("document.querySelector('#queue .st.ok')", timeout=120000)
                fallback_text = page.locator("#wsNote").inner_text()
                if "Mind AI re-read" not in fallback_text or "Name: Amina Akter" not in page.locator("#txt").input_value():
                    raise AssertionError("Smart low-confidence Mind AI fallback was not observed")
                results["steps"].append("Smart low-confidence fallback reached Mind AI mock")
                save_screenshot(page, "03-smart-fallback.png")

                # ICR and structured banking-form validation route low-confidence fields into review.
                page.locator("#clearQ").click()
                page.locator('#segEngine [data-v="mind-ai"]').click()
                page.locator("#docMode").select_option("handwritten")
                page.locator("#fileIn").set_input_files(str(hand_image))
                page.wait_for_function("document.querySelector('#queue .st.ok')")
                if "handwritten" not in page.locator("#txt").input_value().lower():
                    raise AssertionError("ICR mock transcription was not displayed")
                page.locator("#clearQ").click()
                page.locator("#docMode").select_option("banking-form")
                page.locator("#templateSelect").select_option("loan_application")
                page.locator("#fileIn").set_input_files(str(hand_image))
                page.wait_for_function("document.querySelector('#queue .st.ok')")
                if "amount_mismatch" not in page.locator("#ws").inner_text():
                    raise AssertionError("Form validation flags were not rendered")
                review_input = page.locator('#ws [data-field-value="nid"]')
                review_input.fill("123456789012")
                page.locator('#ws [data-correct]').first.click()
                page.get_by_text("Correction saved", exact=True).wait_for()
                results["steps"].append("ICR/form mock and reviewer correction saved")
                save_screenshot(page, "04-icr-form-review.png")

                # Member role starts KYC and creates an explainable alert for the owner queue.
                do_signout(); do_login("member")
                results["steps"].append("member login")
                save_screenshot(page, "05-member-role.png")
                page.locator('#snav [data-go="identity"]').click()
                page.locator("#kycStartForm [name=purpose]").fill("Synthetic browser verification workflow")
                page.locator("#kycStartForm [name=consent]").check()
                page.locator('#kycStartForm button[type="submit"]').click()
                page.get_by_text("in_progress", exact=False).wait_for()
                session_id = page.evaluate("() => KYC.current")
                page.locator('#kycDocForm input[name="file"]').set_input_files(str(standard_image))
                page.locator('#kycDocForm button[type="submit"]').click()
                page.get_by_text("OCR extracted", exact=False).wait_for()
                page.locator("#kycCamera").click()
                page.wait_for_function("document.querySelector('#kycVideo')?.srcObject?.active === true", timeout=10000)
                page.locator("#kycFaceCapture").click()
                page.get_by_text("Face quality", exact=False).wait_for()
                face_status = page.locator("#kycFaceResult").inner_text()
                if "recapture" in face_status.lower():
                    raise AssertionError("Synthetic camera did not pass the browser-side quality gate")
                page.locator("#kycChallenge").click()
                page.get_by_text("Challenge:", exact=False).wait_for()
                page.locator("#kycLiveness").click()
                page.get_by_text("PAD status", exact=False).wait_for()
                page.locator("#kycReference").set_input_files(str(standard_image))
                page.locator("#kycMatch").click()
                page.get_by_text("manual_review", exact=False).wait_for()
                results["steps"].append("KYC consent, document, face quality, challenge/PAD and face-match review completed")
                save_screenshot(page, "06-kyc-flow.png")

                fraud_response = page.evaluate("""async () => {
                    const s=JSON.parse(sessionStorage.getItem('lipi.session')||localStorage.getItem('lipi.session'));
                    const r=await fetch('/api/fraud/check',{method:'POST',headers:{'Authorization':'Bearer '+s.token,'Content-Type':'application/json'},body:JSON.stringify({domain:'document',signals:{tampered_document:true},evidence_refs:['synthetic-browser-evidence'],link_values:{nid:'0000000000'}})});
                    return {status:r.status,body:await r.json()};
                }""")
                if fraud_response["status"] != 200 or not fraud_response["body"].get("alert_id"):
                    raise AssertionError("Member could not create the synthetic fraud alert")
                alert_id = fraud_response["body"]["alert_id"]

                do_signout(); do_login("owner")
                page.locator('#snav [data-go="fraud"]').click()
                page.locator("#fraudQueue [data-fraud-open]").first.wait_for()
                page.locator(f'#fraudQueue [data-fraud-open="{alert_id}"]').click()
                page.locator("#fraudDetail [data-fraud-disposition]").first.wait_for()
                if "Document alteration" not in page.locator("#fraudDetail").inner_text():
                    raise AssertionError("Fraud alert detail and explanation did not render")
                save_screenshot(page, "07-fraud-detail.png")
                page.locator('#fraudDetail [data-fraud-disposition="false_positive"]').click()
                page.wait_for_function("document.querySelector('#fraudQueue')?.innerText.includes('No alerts') || !document.querySelector('#fraudQueue')?.innerText.includes('tampered_document')")
                page.locator("#fraudRulesCard summary").click()
                page.locator("#fraudRulesLoad").click()
                rules = json.loads(page.locator("#fraudRulesEditor").input_value())
                rules["signals"]["amount_mismatch"]["points"] += 1
                page.locator("#fraudRulesEditor").fill(json.dumps(rules))
                page.locator("#fraudRulesSave").click()
                page.get_by_text("Saved version", exact=False).wait_for()
                audit_check = page.evaluate("fetch('/api/audit/verify',{headers:{'Authorization':'Bearer '+JSON.parse(sessionStorage.getItem('lipi.session')||localStorage.getItem('lipi.session')).token}}).then(r=>r.json())")
                if not audit_check.get("valid"):
                    raise AssertionError("Audit chain failed after UI disposition and rules save")
                results["steps"].append("Fraud queue detail, false-positive disposition, rules save and audit verification completed")

                page.locator('#snav [data-go="identity"]').click()
                page.locator("#kycApplications").click()
                page.locator("#kycReviewList [data-kyc-id]").first.wait_for()
                page.locator("#kycReviewList [data-kyc-id]").first.click()
                page.locator("#kycDecision").wait_for(state="visible")
                page.locator("#kycDecisionValue").select_option("manual_review")
                page.locator("#kycDecisionReason").fill("Synthetic browser reviewer recorded manual review")
                page.locator("#kycDecisionSubmit").click()
                results["steps"].append("Maker-checker KYC review decision recorded by a different account")
                save_screenshot(page, "08-kyc-reviewer.png")

                do_signout(); do_login("viewer")
                results["steps"].append("viewer login")
                if page.locator('#snav [data-go="fraud"]').count() and page.locator('#snav [data-go="fraud"]').is_visible():
                    raise AssertionError("Viewer was shown a restricted fraud navigation item")
                save_screenshot(page, "09-viewer-role.png")
                page.set_viewport_size({"width": 390, "height": 844})
                page.wait_for_timeout(200)
                width = page.evaluate("({inner:innerWidth,doc:document.documentElement.scrollWidth,body:document.body.scrollWidth})")
                results["viewports"].append({"width": 390, **width})
                if width["doc"] > 390 or width["body"] > 390:
                    raise AssertionError(f"Mobile horizontal overflow: {width}")
                save_screenshot(page, "10-mobile-390.png")

                results["alert_id"] = "synthetic-redacted"
                results["kyc_session"] = "synthetic-redacted"
                results["audit_chain_valid"] = True
                results["blocked_external_requests"] = len(blocked_external)
                results["console_errors"] = console_errors
                results["page_errors"] = page_errors
                if console_errors or page_errors:
                    raise AssertionError(f"Browser console errors: {console_errors}; page errors: {page_errors}")
                if blocked_external:
                    raise AssertionError(f"Browser attempted external network requests: {blocked_external}")
                context.close(); browser.close()

            (EVIDENCE / "browser-console.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            return results
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(timeout=5)


if __name__ == "__main__":
    outcome = run()
    if outcome.get("status") == "blocked":
        print(json.dumps(outcome, ensure_ascii=False))
        sys.exit(2)
    print(json.dumps({"steps": outcome["steps"], "viewports": outcome["viewports"], "console_errors": len(outcome["console_errors"]), "page_errors": len(outcome["page_errors"]), "external_requests": outcome["blocked_external_requests"]}, ensure_ascii=False))

# Verification report

Branch: lipi/openai-icr. No merge or deployment was performed. The workspace execution service went offline during Phase E. The following test totals distinguish the run that completed from the final tree.

## Phase commits and paths

| Phase | Commit | Scope |
|---|---|---|
| A | 44d765a587d4f0e0fc30a90334e9806a9e0050c3 | P1 fraud/auth fixes |
| B | 9036b99965e2c3dbc3719168791587c9303b13de | Fraud, audit, retention, backup and local assets |
| C | 81eaad2f45dec503094e8c6c7a68f2186ded2d69 | Accuracy/provider harness and integration setup |
| D | 36c008991140d415e97a73adb4233046d9f7fe09 | Browser harness and explicit blocker record |
| E | final handoff commit | Documentation, opt-in demo-copy regression and empty-state wording |

Changed paths by phase:

- A: backend/app/fraud.py; backend/app/main.py; backend/app/security.py; backend/tests/test_api.py; index.html.
- B: backend/app/audit_anchor.py; backend/app/fraud.py; backend/app/main.py; backend/tests/test_api.py; backend/tools/audit_anchor.py; backend/tools/retention_sweep.py; index.html; vendor/fonts/LICENSE-Manrope; vendor/fonts/LICENSE-NotoSansBengali; vendor/fonts/manrope-latin-variable.woff2; vendor/fonts/noto-sans-bengali-latin-variable.woff2; vendor/fonts/noto-sans-bengali-variable.woff2; vendor/pdf/LICENSE-html2canvas; vendor/pdf/LICENSE-jsPDF; vendor/pdf/html2canvas.min.js; vendor/pdf/jspdf.umd.min.js; vendor/pdfjs/LICENSE; vendor/pdfjs/pdf.min.js; vendor/pdfjs/pdf.worker.min.js; vendor/tesseract/APP-LICENSES; vendor/tesseract/CORE-LICENSE; vendor/tesseract/LICENSE; vendor/tesseract/WORKER-LICENSES; vendor/tesseract/tesseract-core-lstm.wasm; vendor/tesseract/tesseract-core-lstm.wasm.js; vendor/tesseract/tesseract-core-simd-lstm.wasm; vendor/tesseract/tesseract-core-simd-lstm.wasm.js; vendor/tesseract/tesseract.min.js; vendor/tesseract/worker.min.js.
- C: backend/INTEGRATION_RUNBOOK.md; backend/app/main.py; backend/app/providers.py; backend/poc/images/handwritten-ben.png; backend/poc/images/handwritten-eng.png; backend/poc/images/printed-bank-form-ben.png; backend/poc/images/printed-ben.png; backend/poc/images/printed-eng.png; backend/poc/labelled_set.jsonl; backend/tests/test_accuracy_poc.py; backend/tests/test_api.py; backend/tools/accuracy_poc.py; compose.yaml.
- D: backend/requirements-browser.txt; backend/tests/browser_app.py; backend/tests/browser_e2e.py; docs/evidence/browser/browser-blocked.json.
- E: README.md; index.html; backend/tests/test_frontend_contract.py; docs/compliance/TEST_REPORT.md; docs/compliance/SECURITY_CONTROLS.md; docs/compliance/THREAT_MODEL.md; docs/compliance/MODEL_CARD.md; docs/compliance/TRACEABILITY.md.

## Executed verification

| Check | Result | Evidence |
|---|---|---|
| Backend suite before the Phase E regression addition | PASS, 27 tests in 21.062 seconds | unittest discovery over backend/tests at Phase D code head |
| Final test count | 28 tests in final tree; 27 were run and passed before the workspace went offline | The new 28th test checks that demo controls remain opt-in and production empty-state copy is neutral; it was not run |
| Phase A fraud/auth regressions | PASS | Match score 94 becomes zero fraud risk/pass; score 40 routes to review/block; denials persist alert and audit; rules require the full set; unknown internal signals are ignored; audit event allowlist and prod mock boundary tested |
| Role migration and sessions | PASS | Legacy role settings gain default fraud permissions without replacing custom roles; refresh-token reuse revokes its family; absolute session cap and username-plus-IP progressive throttle tested |
| Phase B fraud, audit and retention | PASS | Shared-device exemption/time window, velocity, server-derived signals, export aggregation/cooldown, alert disposition/stats, unique audit sequence/rechain/verify/anchor, legal hold, corrupt evidence and delete failure paths tested |
| Backup and restore | PASS in local SQLite | Employees, files, documents, accounts, wallet/KYC, audit/hash state, refresh/revoked, rate-limit and fraud tables round-tripped |
| Recognition/provider contracts | PASS with mocks | OpenAI Responses schema and invalid-response cases; document/PAD/face not-configured, timeout, error and low-score paths |
| Accuracy harness | PASS as plumbing only | Five synthetic labels; mock-empty output yielded exact match precision/recall 0.000; harness printed real Bangla/English handwriting accuracy UNMEASURED |
| PAD harness | PASS as calculation plumbing only | Static supplied labels; no PAD model was run |
| Python compilation | PASS | app, tests and tools compiled at the Phase D head |
| Browser end-to-end | BLOCKED | Playwright Chromium executable missing at /home/agent/.cache/ms-playwright/chromium_headless_shell-1234/chrome-headless-shell-linux64/chrome-headless-shell; official Playwright CDN download returned HTTP 403; system launcher points to missing /usr/lib/chromium/chromium. Connected Chrome returned ERR_CONNECTION_REFUSED to workspace port 40087. |
| PostgreSQL/S3-MinIO | NOT RUN | Docker and Podman were unavailable; compose.yaml and backend/INTEGRATION_RUNBOOK.md are supplied |
| Fresh clone | BLOCKED | git clone failed before checkout with “SSL certificate problem: self-signed certificate in certificate chain”. TLS checks were not bypassed. |

## Browser evidence

The requested owner/member/viewer login, Standard OCR, Smart fallback, ICR form, reviewer correction, KYC click-through, fraud queue disposition/rules save, audit check, 390 px overflow and console-clean network-block run remain UNVERIFIED. No product screenshots or browser console log were created. docs/evidence/browser/browser-blocked.json is the recorded launch failure, not a successful UI screenshot.

## Accuracy and PAD interpretation

Bundled handwriting samples are synthetic simulations. The accuracy harness was run with a mock returning no fields; its zero exact-match values describe that mock output only. Real Bangla and English handwriting field precision/recall remain UNMEASURED until a consented representative set is labelled and evaluated against a configured provider.

The PAD fixture output is arithmetic over static labels, not a provider result. No physical device attack campaign or biometric performance measurement was performed.

## Remaining unverified items

- Final Phase E 28th static test and final-tree suite execution were blocked by the workspace going offline.
- No fresh clone was obtained due the TLS certificate error. GitHub connector created the branch commits, but the runtime suite was not run in a clone.
- Real OpenAI inference, model/version behavior, tokens/cost and Bangla handwriting quality.
- PostgreSQL, S3/MinIO, production secret management, deployment and disaster recovery.
- Production face/PAD/document/screening/NID/core-banking/signature providers and biometric performance.
- Browser UI, offline asset behavior, screenshots, console log, mobile layout, accessibility audit and penetration test.
- PDF/A export, full periodic review, product ceiling enforcement and production reporting.

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. The design statement does not imply external assessment or measured performance.

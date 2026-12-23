# Mind DMS by Mindnetik

Mind DMS is the Mindnetik document workspace with bilingual OCR/ICR, a Digital KYC Engine and a Fraud Detection Engine. The single-page interface calls a FastAPI backend. IndexedDB is used only for local OCR model caching; the backend is the employee-data system of record.

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. This is a design target. No external lab report, institution decision or biometric performance figure is represented.

## Product areas

- Employee biodata, review, required files, bulk upload, ZIP download and employee backup/restore.
- Digitized document vault with metadata, search, tags, sharing, file blobs and audit events.
- Standard on-device Tesseract OCR, Smart Tesseract with Mind AI fallback, and server-side Mind AI OCR/ICR/form extraction.
- Banking form templates for account opening, loan application, deposit slip, withdrawal slip and cheque.
- Digital KYC Engine for consent, document capture/extraction, face quality, PAD challenge, 1:1 match, manual decision, identity wallet and reporting.
- Fraud Detection Engine for explainable bilingual rule scores, alerts, assignment, disposition and evidence export.
- Server-side roles and permissions, append-only hash-chained audit, encrypted backup/restore and encrypted blob storage.

## Local setup

Use Python 3.11+. Create a virtual environment and install backend/requirements.txt. Set JWT_SECRET, DATA_ENCRYPTION_KEY and LIPI_BOOTSTRAP_USERS in the server environment. Supply a different password for each bootstrap account; none is shipped in the repository.

Start the local SQLite/filesystem service with:

    uvicorn backend.app.main:create_app --factory --reload

Set OPENAI_API_KEY and OPENAI_MODEL only in the backend environment for Mind AI. The browser never receives the provider key. PostgreSQL and S3-compatible storage configuration exists, but this run did not execute PostgreSQL or S3/MinIO integration.

LIPI_MOCK_PROVIDERS=true enables synthetic adapters for local tests. It does not provide real document, face, PAD, NID, screening or core-banking decisions. Health fails closed while mock providers are active.

## Verification

The backend suite had 27 passing tests at the Phase D head. Phase E adds a static frontend regression test, making 28 tests in the final tree; the workspace went offline before the new test could be run. See docs/compliance/TEST_REPORT.md for the exact boundary.

The browser harness requires Playwright and a local Chromium install. Install backend/requirements-browser.txt, run python -m playwright install chromium, then python backend/tests/browser_e2e.py. In this environment the executable was missing, its official download returned HTTP 403, and connected Chrome could not reach the workspace listener. No application screenshot or clean-console browser result is available.

## Known limits

- Real Bangla and English handwriting accuracy is **UNMEASURED**. Bundled examples are synthetic and do not represent genuine forms.
- No production face matcher, PAD, document-tamper, identity registry, screening or core-banking provider is configured. Face/PAD performance is unmeasured.
- Fraud rules are explainable and synthetically tested, but have no measured detection or false-positive performance.
- Video KYC is a labelled workflow mock. WebRTC capture is not configured.
- PDF/A output, full periodic review, product transaction ceiling enforcement and production branch/agent reporting are incomplete.
- Retention deletion is tested with temporary local storage. Scheduling, S3/MinIO and backup/provider deletion are unverified.
- No deployment, merge, live OpenAI call, Postgres/S3 run or institution assessment was performed.

See docs/compliance/ for traceability, privacy, security and test evidence.

<p align="center"><img src="assets/dpsl-logo.png" alt="DPSL" width="96"></p>

# Lipi / DPSL

Lipi is the DPSL employee and document management workspace with a bilingual OCR/ICR studio and a named **Digital KYC Engine**. The interface remains a single `index.html`; employee, document, account, audit and KYC records are held by the FastAPI backend. IndexedDB is used only for local OCR model caching.

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. This is a design target. No independent lab evaluation, bank approval, or biometric performance figure is represented.

## Product areas

- Employee biodata, review, required files, bulk upload, bulk ZIP download and employee backup/restore.
- Digitized document vault with metadata, text search, tags, sharing, file blobs and audit events.
- OCR studio with Standard (on-device Tesseract), Smart (Tesseract then server-side Lipi AI below the configured threshold), and Lipi AI (server-side OpenAI Responses API) engines.
- Banking form extraction templates for account opening, loan application, deposit slip, withdrawal slip and cheque. Field validation flags route uncertain records to a human correction queue.
- Digital KYC Engine sessions for consent, document capture/extraction, face quality, PAD challenge, 1:1 match, manual decisions, wallet credentials, provider hooks, paper fallback and reporting.
- Fraud Detection Engine for explainable bilingual rule scores, alert assignment/disposition, HMAC-linked references, case export and versioned rules shared with OCR/forms, KYC and DMS.
- Server-side accounts, roles, permissions, settings, a hash-chained append-only audit log, encrypted backup/restore and encrypted blob storage.

## Local setup

Use Python 3.11+ and Node.js only if you want to check the inline browser script. From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
```

Set environment variables in the server process. `backend/.env.example` lists all supported names. Generate a JWT signing secret, data encryption key and distinct password for each bootstrap user locally; do not put generated values in this repository. `LIPI_BOOTSTRAP_USERS` accepts a JSON array with `username`, `name`, `role` and `password` per account. Duplicate account passwords are rejected. No default account is shipped.

For a local SQLite and filesystem run, configure `JWT_SECRET`, `DATA_ENCRYPTION_KEY` and `LIPI_BOOTSTRAP_USERS`, then start:

```bash
uvicorn backend.app.main:create_app --factory --reload
```

The FastAPI app serves the repository's `index.html` and assets on the same origin by default (`LIPI_SERVE_FRONTEND=true`), so the page can call `/api`; a production reverse proxy can serve the static files separately. For separate origins, set `CORS_ORIGINS` to an exact list of allowed frontend origins. Set `OPENAI_API_KEY` and `OPENAI_MODEL` only in the backend environment to enable Lipi AI. The application does not include a model name or key. PostgreSQL is supported with `DATABASE_URL`; SQLite is intended for local development. S3/MinIO is selected with `S3_BUCKET` and its server-side connection settings.

`LIPI_MOCK_PROVIDERS=true` enables explicitly synthetic KYC adapters for local tests. Keep it unset for normal operation. It does not provide real document, face, PAD, NID, screening or core-banking decisions.

## Verification

Run the backend acceptance tests with:

```bash
python -m unittest discover -s backend/tests -v
```

The tests use synthetic images, ephemeral test credentials and mock providers. They do not call a live OpenAI account. The standards and deployment evidence pack is in [`docs/compliance/`](docs/compliance/TRACEABILITY.md).

## Known limits

- Bangla handwriting accuracy is **UNMEASURED** until a representative POC with consented forms is run. Model-reported confidence is not calibrated accuracy.
- No production face matcher or PAD provider is configured. Face quality uses basic client-supplied metrics; pose, occlusion, depth, camera attestation and injection detection are not demonstrated.
- Fraud rules accept synthetic/provider signal inputs and determine routing, but thresholds have no measured detection or false-positive performance. Production document, PAD, signature-specimen, device-graph and core-banking providers are not connected.
- Government NID, sanctions/PEP/adverse-media and core-banking adapters are interfaces only. No external screening result is fabricated.
- The local video KYC workflow is a labelled state mock; WebRTC agent capture is not configured.
- PDF/A evidence export, transaction ceiling enforcement, complete periodic review scheduling, and branch/agent productivity data are not implemented. Raw KYC image deletion is available through an admin sweep endpoint and `python backend/tools/retention_sweep.py`; an operator must schedule that command.
- Bangladesh Bank BRPD-1 Circular No. 08 (11 March 2026; effective 1 September 2026) and its payment-system/BACPS reference page were checked on 20 December 2026 and are linked in the deployment evidence. Lipi is not assessed against the circular, does not enforce product ceilings, and has no institution approval claim.

## Files

```text
index.html                  DPSL interface and Tesseract OCR
backend/app/                FastAPI, auth/RBAC, data, recognition and KYC
backend/tests/              Synthetic API and validation checks
backend/tools/              Internal PAD metric harness and scheduled KYC retention command
docs/compliance/            Traceability, security, privacy and test evidence
models/                     Bangla and English Tesseract data
assets/dpsl-logo.png        DPSL logo
```

Migration note: this repository replaces the original Claude artifact runtime with the Lipi backend and OpenAI Responses API. Previous artifact-only engine preference values are ignored; choose an engine again in Lipi settings.

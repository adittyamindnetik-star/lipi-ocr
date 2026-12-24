# Mind DMS API

FastAPI backend for Mindnetik employee and document records, server-side accounts/RBAC, OCR/ICR, review, encrypted backup, the identity wallet, Digital KYC Engine and Fraud Detection Engine.

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. Its live PAD and face providers are not included; mock adapters are synthetic plumbing checks only.

## Start locally

Install `backend/requirements.txt`, set process environment variables from `backend/.env.example`, and run from the repository root:

```bash
uvicorn backend.app.main:create_app --factory --reload
```

Set `JWT_SECRET`, `DATA_ENCRYPTION_KEY`, and a JSON array in `LIPI_BOOTSTRAP_USERS`, for example `[{"username":"owner","name":"Workspace owner","role":"owner","password":"<unique-secret>"},{"username":"member","name":"Records staff","role":"member","password":"<different-secret>"},{"username":"viewer","name":"Read only","role":"viewer","password":"<another-secret>"}]`. Bootstrap role values are `owner`, `member` and `viewer` for the preview account set. Owner is a reserved all-permissions role, receives its effective permissions from `/api/auth/me`, and cannot be assigned through account management. Each account must have its own password. Account passwords are independently salted and hashed while seeding. No default account or shared password is shipped. Keep generated values outside the repository.

Set `OPENAI_API_KEY` and `OPENAI_MODEL` only in the backend environment to enable Mind AI. For a preview POC, Gemini can be selected by setting both `GEMINI_API_KEY` and `GEMINI_MODEL`; its OpenAI-compatible Chat Completions request is mock-tested. Gemini free-tier use is limited to synthetic documents because submitted data may be used to improve Google products. Do not use cloud OCR for pilots or send client documents to Gemini: pilot processing must remain on-premise/in Bangladesh. The active model is read from backend configuration and shown by `/api/health`. `DATABASE_URL` accepts SQLite and PostgreSQL URLs. SQLite is the local-development default. Set `S3_BUCKET` and server-side S3/MinIO values for object storage; without it, local blobs are written below `BLOB_DIR`.

The interface expects `/api` on the same origin. For a separate frontend host, set `CORS_ORIGINS` to exact origin names and put TLS, ingress request limits and operational monitoring in front of the API.

## Overview aggregates

`GET /api/overview` requires `dash.view` and reads only existing document, recognition, review, KYC, fraud and audit tables. It has no employee or workforce counts. Recognition, vault and review totals are scoped to the caller unless `dig.all` is granted. KYC status totals require `kyc.report`, fraud totals require `fraud.view`, and callers without those permissions receive `null` for those sections. Recent activity returns at most ten timestamps and event names; users without `adm.audit` see only their own events. Audit details and record values are never included.

## Fraud Detection Engine

`POST /api/fraud/check` accepts typed signals, evidence references, link values and optional model scores. Signal rules produce bilingual reasons, a 0–100 score and final pass/review/block route. Only hashed link values are stored for case linkage. Alerts support list/detail, assignment, false-positive/confirmed/inconclusive disposition, evidence JSON and summary statistics. `/api/fraud/rules` is admin-only; each accepted update adds a version and audit event. OCR form recognition, KYC document/PAD/face checks and repeated DMS downloads feed the shared rule engine. Inputs and thresholds are not measured fraud detection; provider and institutional baselines are required for production tuning.

## Session and audit controls

Access JWTs expire after 15 minutes and carry a unique token ID. A seven-day opaque refresh token is stored by hash, rotated on each use, revoked at logout and invalidated on password change. Failed sign-ins are rate-limited in the database by a hash of the normalized username; ten failures in ten minutes return 429, including across process restarts. `/api/audit/verify` checks the SHA-256 event chain and state head. SQLite/PostgreSQL triggers reject audit row update/delete. A hash chain detects accidental or unsophisticated edits; it does not replace off-host signed audit storage or administrator separation.

## KYC provider state

Session, consent, document evidence, face quality metadata, challenge, decision and wallet records have API workflows. KYC document and submitted face images are encrypted with `DATA_ENCRYPTION_KEY` before blob storage. `/api/kyc/retention/sweep` enforces the configured age and removes expired raw image blobs and wallet references; `backend/tools/retention_sweep.py` is intended for an operator-managed cron/systemd schedule. A synthetic deletion test passes. The face quality values are basic client metrics, and the mock face/PAD providers make no identity or attack-detection claim. NID, sanctions/PEP/adverse-media and core-banking provider hooks return no real results. Video KYC is a workflow mock.

Current e-KYC design reference: Bangladesh Bank BRPD-1 Circular No. 08, “Guidelines on Electronic Know-Your-Customer (e-KYC),” dated 11 March 2026 and effective 1 September 2026: <https://www.bb.org.bd/mediaroom/circulars/brpd/mar112026brpd-108.pdf>. The app has not been assessed against the circular. Tier labels, paper fallback and workflow steps do not establish that assessment. See `../docs/compliance/DEPLOYMENT_BANK.md`.

## Tests

```bash
python -m unittest discover -s backend/tests -v
python backend/tools/pad_evaluate.py backend/tests/fixtures/pad_synthetic.csv
```

These checks use synthetic data and mock adapters. They do not call a live OpenAI account or measure production biometric/document performance.

## Offline local OCR/ICR POC

Run the five bundled synthetic labels against a local adapter command (no model is downloaded by this repository):

```bash
LIPI_LOCAL_ICR_COMMAND="python /absolute/path/to/your_adapter.py" \
LIPI_LOCAL_ICR_TIMEOUT_SECONDS=120 \
python backend/tools/accuracy_poc.py --dataset backend/poc/labelled_set.jsonl
```

Alternatively set `LIPI_LOCAL_ICR_ENDPOINT=http://localhost:PORT/recognize` instead of the command variable. Only loopback HTTP endpoints are accepted. The adapter receives one JSON object per form on stdin (command) or by POST (endpoint), with `image_path`, `image` as a data URI, `mode`, `lang`, `template_id` and `template`. It returns one JSON object on stdout or as the HTTP response: OCR `{ "text": "..." }`, ICR `{ "lines": [{"text":"..."}] }`, or form `{ "fields": [{"key":"...","value":"...","raw_text":"...","flags":[]}] }`. A top-level `result` object is also accepted. The adapter must not write logs to stdout; send logs to stderr. Do not pass ground-truth labels to the engine.

The report includes exact field match, character error rate over `expected_text`, hallucinations for labelled blank fields, amount-mismatch flag rate for cases with both amount fields, elapsed seconds per form, and field precision/recall. The bundled five examples are synthetic; handwriting images are simulations, not genuine handwriting. The bundled set has no populated amount-form pair, so its amount-mismatch rate is reported as not applicable. The script prints real Bangla/English handwriting accuracy as **UNMEASURED** until an appropriately labelled real set is run. A run with no configured engine uses an empty-output harness stub and is not an engine measurement.

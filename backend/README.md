# Mind DMS API

FastAPI backend for Mindnetik employee and document records, server-side accounts/RBAC, OCR/ICR, review, encrypted backup, the identity wallet, Digital KYC Engine and Fraud Detection Engine.

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. Its live PAD and face providers are not included; mock adapters are synthetic plumbing checks only.

## Start locally

Install `backend/requirements.txt`, set process environment variables from `backend/.env.example`, and run from the repository root:

```bash
uvicorn backend.app.main:create_app --factory --reload
```

Set `JWT_SECRET`, `DATA_ENCRYPTION_KEY`, and a JSON array in `LIPI_BOOTSTRAP_USERS`. Each account must have its own password. Account passwords are independently salted and hashed while seeding. No default account or shared password is shipped. Keep generated values outside the repository.

Set `OPENAI_API_KEY` and `OPENAI_MODEL` only in the backend environment to enable Mind AI. For a preview POC, Gemini can be selected by setting both `GEMINI_API_KEY` and `GEMINI_MODEL`; its OpenAI-compatible Chat Completions request is mock-tested. Gemini free-tier use is limited to synthetic documents because submitted data may be used to improve Google products. Do not use cloud OCR for pilots or send client documents to Gemini: pilot processing must remain on-premise/in Bangladesh. The active model is read from backend configuration and shown by `/api/health`. `DATABASE_URL` accepts SQLite and PostgreSQL URLs. SQLite is the local-development default. Set `S3_BUCKET` and server-side S3/MinIO values for object storage; without it, local blobs are written below `BLOB_DIR`.

The interface expects `/api` on the same origin. For a separate frontend host, set `CORS_ORIGINS` to exact origin names and put TLS, ingress request limits and operational monitoring in front of the API.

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

# Privacy and data handling

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. This is a design target only. Before processing real people, the institution must establish lawful purpose, notices, processor terms, current Bangladesh requirements, retention, consent and rights procedures.

## Data inventory

| Data | Purpose | Location / protection | Current behavior |
|---|---|---|---|
| Account identifiers and password hashes | Authentication and authorization | Database; per-account PBKDF2 hash and salt | Password is not returned by account APIs. Account lifecycle retention is not configured. |
| Employee biodata and files | HR workflow | Database and blob store; employee fields and uploaded files are encrypted at application layer | API is the system of record. IndexedDB is not used for employee records. |
| Digitized document metadata, text and file blob | DMS, search, review and sharing | Database and blob store; API RBAC and encrypted payloads/blobs | Access, edits, file views and exports emit audit events. |
| OCR/ICR image | Transcription and extraction | Sent from backend to configured OpenAI Responses API | Image bytes are not included in application logs. Provider processing terms, region and data retention must be reviewed before enabling it for personal data. |
| KYC consent, purpose and device/IP signals | Session trace and risk routing | Encrypted database fields | Session API exposes scoped fields to the owner or reviewer. IP is stored as a salted digest, not the raw address. |
| KYC document image | Capture and human/provider review | Encrypted blob store | `raw_image_retention_days` is configurable, with a default of 90 days. The API sweep and CLI delete expired raw blobs and remove credential photo references; the institution must schedule the CLI. |
| KYC face capture image | Quality and later configured matching workflow | Encrypted blob store via the face quality route | Uses the same configurable sweep. A synthetic expiry test verifies the blob and reference are removed. The current quality checks are client metrics. |
| Face matching inputs | 1:1 provider request | Passed to the configured provider in memory | Current mock tests do not persist matcher inputs. A production provider contract and data flow review is required. |
| Wallet credential and photo reference | Consent-based identity sharing | AES-GCM encrypted database payload; face image remains an encrypted blob; owner photo views and password-protected share accesses are audited | Holds masked NID reference, display fields, expiry and consent metadata plus a reference to captured face evidence; no biometric template is generated. |
| Audit events | Accountability and review | Append-only database table in SQLite; PostgreSQL trigger is present but not exercised here | Event payloads should stay minimal. Retention, access and offsite archive policy remain institution decisions. |

## Consent and purpose

Starting a KYC session requires a stated purpose, language and affirmative consent. The recorded notice version is currently a placeholder (`1.0`); replace it with the institution's approved bilingual notice and versioning process. Sharing a wallet credential also requires a holder confirmation, a recipient password and an expiry, and share access is audit-logged. Consent does not replace a legal basis or a provider contract. A paper-assisted path can be recorded when digital checks fail.

## Access, correction and deletion

Role checks protect backend operations. OCR/ICR corrections record reviewer ID and timestamp. KYC applications can be read/exported by authorized reviewers, and wallet credentials can be revoked. The current KYC retention endpoint deletes associated image blobs and appends an audit event. A complete customer subject-access, correction, consent-withdrawal and deletion request workflow across backups, replicas and external providers is not implemented.

## Retention and data locality

The raw image retention setting is enforced when `/api/kyc/retention/sweep` runs or `python backend/tools/retention_sweep.py` is scheduled. Set period-specific schedules, legal holds and disposition controls with the institution. The synthetic test verifies removal from an in-memory blob store; local filesystem and S3/MinIO deletion behavior, backup-copy expiry and external-provider deletion remain unverified. SQLite/local filesystem are development options; PostgreSQL and S3/MinIO-compatible storage permit a Bangladesh-hosted/on-prem deployment design. This repository does not itself provide a deployment, regional guarantee or KMS.

## Biometrics and templates

No face template is generated in this branch. If a future matcher creates a template, use encrypted and cancelable templates, separate key custody, purpose limitation, explicit notice/consent, access logs and tested deletion. Do not store raw face images longer than the approved need. Current face evidence is encrypted in blob storage and the local age-based deletion path is tested; production scheduling and remote/backup deletion are not verified.

# Traceability and evidence map

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. This maps design areas to repository evidence, not to a clause-level assessment.

| Requirement | Standard/guidance area | Evidence and state |
|---|---|---|
| Explainable fraud scores, shared rules, alerts, linkage and disposition | ISO/IEC 27001/27002 themes; ISO/IEC 23894; ISO/IEC 42001 | Deterministic bilingual pass/review/block rules with evidence refs, severity, assignment, SLA and versioned admin changes. Synthetic tamper, duplicate, amount, PAD, bulk export, maker denial and false-positive tests. Partial: no production signals or measured fraud performance. |
| Consent, session expiry and KYC history | ISO/IEC 27701 themes; e-KYC workflow | Purpose/consent and versioned steps, reviewer/time and audit. Synthetic route tests. Partial: notice and consent-withdrawal policy require institution work. |
| Document capture/extraction/validation | ISO/IEC 25010 themes; e-KYC workflow | Encrypted evidence, OCR/ICR, NID/DOB/expiry checks and MRZ parser. Synthetic document and expired-document tests. Partial: no connected NID, QR/barcode, production classification/tamper provider or real-form measurement. |
| Face quality and recapture | ISO/IEC 29794-1/-5 | Client size, brightness/sharpness and optional pose metrics precede match. Synthetic quality route. Partial: face detection, occlusion and standardized quality are not validated. |
| Face format | ISO/IEC 39794-5 | Capture metadata and encrypted evidence reference. Planned: no interoperability encoder/test. |
| PAD and attack evidence | ISO/IEC 30107-1/-2/-3 | One-use challenge, provider adapter and static-label calculation harness. Mock contract tests. Partial: no production PAD or physical attack campaign; values are not model measurements. |
| Injection/replay controls | Separate engineering controls | Nonce, expiry and one-use record. Partial: attestation, virtual-camera, emulator, injection and deepfake detection not established. |
| Face match/FAR/FRR/BPCER | ISO/IEC 19795-1 | Configurable threshold, normalized score and manual review; synthetic routes. Partial: no live matcher or measured FAR/FRR/BPCER. |
| Auth, RBAC and refresh sessions | ISO/IEC 27001/27002 themes | Individual hashes, server permission checks, 15-minute access token, family reuse revocation, 30-day cap and username-plus-IP throttle. Local synthetic tests pass; MFA and distributed limits remain. |
| Audit integrity and external anchor | ISO/IEC 27001/27002 accountability | Unique sequence, prev/entry hash, append-only local controls, verify endpoint, legacy rechain and Ed25519 anchor tool. Local tests pass; Postgres and off-host custody unverified. |
| Retention and records | ISO/IEC 27701; ISO 15489-1 | Age check, legal hold, corrupt-evidence reporting and DB-first deletion. Local temporary blob tests. Partial: remote storage, backup/provider deletion and scheduling unverified. |
| Backup/restore | ISO/IEC 27001/27002 backup themes | Encrypted backup includes employee/files/docs/accounts, wallet/KYC, audit/security and fraud tables. Local SQLite round-trip passes; Postgres/S3 and disaster recovery unverified. |
| Lifecycle, quality and tests | ISO/IEC/IEEE 12207; ISO/IEC 25010; ISO/IEC/IEEE 29119 | Phase commits, regression tests, model inventory and report. 27 tests passed before a final static test was added; final added test and final-tree suite were not run. Coverage percentage not collected. |
| Accessibility, bilingual UI and browser recovery | ISO 9241-210; ISO/IEC 40500 | Bangla/English labels and browser harness. Browser role login, OCR, fallback, ICR, KYC, 390 px and offline-network checks blocked by missing Chromium, HTTP 403 download and workspace/browser isolation. No screenshots. |
| DMS records and bulk access | ISO 15489-1; ISO 30301 principles | Server-backed records, audit, metadata, legal hold, export aggregation/cooldown and backup. Synthetic tests pass; operational browser proof and retention governance remain. |
| PDF/A | ISO 19005 | JSON evidence manifest exists. Planned: PDF/A generation and validation not implemented. |
| AI inventory and oversight | ISO/IEC 42001; ISO/IEC 23894 | Runtime-selected model, strict schema, mock label, human review and accuracy harness. Partial: live provider, representative handwriting POC, bias/drift monitoring absent. |
| Banking and provider integrations | Institution e-KYC/ICT/payment obligations | On-prem configuration path, paper-assisted state, maker/checker and provider interfaces. Partial: no institution assessment, product ceiling enforcement, registry/screening/core integration or clearing connection. |

## Verification boundary

The latest completed backend run passed 27 tests on local SQLite. Phase E added one static frontend contract test, which was not executed after the workspace went offline. PostgreSQL/S3-MinIO were not run because Docker and Podman were unavailable. A fresh clone failed with a self-signed certificate chain error. Browser flows could not run because Chromium was missing and the connected browser could not reach the workspace listener. Full details are in TEST_REPORT.md.

## Evidence rules

Synthetic and mock values show code paths only. They are not accuracy, fraud-detection, APCER/BPCER or face-match performance results. Bangla and English handwriting accuracy is UNMEASURED until a consented representative labelled set is evaluated against a configured provider. Future public statements must trace to executed evidence and retain the limitations in that row.

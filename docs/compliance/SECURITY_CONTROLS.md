# Security controls status

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. This is a repository evidence checklist, not an ISMS assessment.

| Control | Status and evidence |
|---|---|
| Authentication and account passwords | Implemented and locally tested: individual salted hashes; distinct bootstrap passwords supplied by environment; no default password shipped. |
| Server-side RBAC | Implemented and locally tested: route permission checks, role migration, audit-event allowlist and maker/checker denials. |
| Sessions | Implemented in SQLite tests: 15-minute access token, rotating hashed refresh tokens, token-family revocation on reuse and a 30-day absolute cap. MFA and key rotation remain. |
| Login throttling | Implemented in SQLite tests: persistent progressive limits use normalized username hash plus IP digest. Distributed PostgreSQL concurrency and ingress throttling remain unverified. |
| Audit chain | Implemented/tested locally: unique sequence, previous/entry hashes, append-only SQLite controls, legacy rechain, verification endpoint and tamper detection. PostgreSQL behavior is unverified. |
| External audit anchor | Ed25519 signed-chain-head export and verify tool implemented; cryptographic tests pass. Off-host custody and scheduled export were not operated. |
| Encryption | Partial: AES-GCM application encryption with environment key. KMS/HSM, key rotation, separated custody and recovery remain. |
| Provider secret handling | Implemented in code: OpenAI key server-side; browser calls backend; no image body in logs. No live provider request was made. |
| Request limits and timeouts | Implemented; recognition schema/timeout/retry behavior covered with mock transport. Ingress limits were not independently measured. |
| Fraud rules | Implemented/tested with synthetic inputs: full signal-set update, admin-only versioning, bilingual reasons, audit, shared-device time windows, branch-device exemption, export cooldown and server-derived operational signals. Real providers and thresholds are absent. |
| Maker/checker | Partial: maker cannot review own KYC decision or disposition own fraud alert. Institution role lifecycle and dual-control administration remain. |
| Backup/restore | Local SQLite round trip covers business, audit, session-security and fraud tables. PostgreSQL/S3-MinIO and disaster recovery were not run. |
| Retention | Temporary local tests cover age, legal hold, corrupt evidence, DB commit ordering and blob-delete failure. Remote storage, backup/provider deletion and scheduled operation remain unverified. |
| Local assets | Tesseract, PDF.js, jsPDF, html2canvas and fonts are vendored. Browser offline-loading proof was blocked by missing Chromium. |
| Monitoring, incident response and external review | Partial/planned: local operational logs exist; no SIEM, incident rehearsal, SBOM, dependency scan, penetration test or institution review was run. |
| PostgreSQL and S3/MinIO | Compose/runbook supplied; integration was not run because Docker and Podman were unavailable. |

See TEST_REPORT.md for executed commands and limits. Synthetic tests establish code paths only.

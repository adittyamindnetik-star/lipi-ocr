# Threat model

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. This threat model records assumptions and residual risks; it does not establish attack detection.

## Assets and boundaries

- Employee records, NID/passport/address images, OCR/ICR output, account credentials, KYC steps/decisions, wallet credentials and audit evidence.
- Browser ↔ API; API ↔ PostgreSQL/SQLite; API ↔ local/S3-compatible blob storage; API ↔ OpenAI/provider networks; operator ↔ backup.
- JWT signing key, application data-encryption key, OpenAI API key, database credentials and backup passphrase.

## Threats and current controls

| Threat | Current controls | Residual risk / state |
|---|---|---|
| Printed photo, screen replay, video replay and mask | Active challenge record and one-use nonce; provider hook; internal species catalogue | No live PAD is configured. Mock results do not detect attacks. No device attack campaign is completed. |
| Camera injection, virtual camera or emulator | Challenge nonce and expiry are bound to a backend session; UI records a camera-source label | Browser labels can be spoofed. Attestation, virtual-camera detection, emulator checks and injected-frame detection are not implemented. |
| Replay or duplicate request | Challenge ID can be consumed once; expiry checked | General request idempotency and server-side capture provenance are incomplete. Challenge possession does not prove a physical camera. |
| Deepfake or generated face | Manual review route and provider boundary | No deepfake detector is configured; no result establishes that a live person was present. |
| NID/passport alteration or substitution | Encrypted evidence, extracted fields, validation flags, MRZ digit checks and human review | No connected EC/NID verification, barcode/QR decoder or production tamper model. OCR text is not proof of authenticity. |
| NID duplicate or velocity abuse | Limited duplicate comparison across stored extraction fields; device ID/IP digest risk signals | No national registry, cross-institution search, durable velocity service or privacy-reviewed device graph. Shared device/network use can create review flags. |
| Tampered documents, repeated identity/device/account, cheque alterations and PAD attacks | Shared explainable rule engine; bilingual reasons, evidence references, severity/SLA queue, HMAC link keys, human disposition and mock provider adapters | Rule inputs and thresholds are not calibrated against representative fraud cases. Production document/PAD models, institutional duplicate links, specimen signature and core-banking signals are absent. A rule alert does not prove fraud. |
| Fraud case insider or self-approval | Server-side reviewer permission, maker cannot disposition own alert, assignment and disposition events are audited, rules create append-only versions | Reviewer identity lifecycle and dual-control administration across real bank roles need institution review. Current feedback labels are operational inputs, not ground truth. |
| Excessive or unusual document export | Download events are audited; configured bulk access threshold can raise a DMS alert; case can be assigned and dispositioned | Threshold needs bank-specific tuning and an independent access baseline. No measured false-positive rate or automatic containment is claimed. |
| Face mismatch or low quality | Quality gate before match and manual-review path; configured threshold | Quality metrics are client-supplied. No live matching model or genuine-user performance evidence. |
| Insider access/export | Server RBAC, SQLite/PostgreSQL append-only triggers, SHA-256 audit hash chain and verification endpoint, scoped document access, encrypted backups | A database administrator who can rewrite the full chain and its head can forge it. External signed/off-host audit anchoring, MFA, privileged access management, central audit export and independent penetration test remain. |
| Credential theft or guessing | Server-side salted password hashing, 15-minute access JWT, one-use rotating refresh token hashes, logout/password-change revocation and persistent ten-failures-per-ten-minutes login throttle | No MFA, refresh-token family reuse response beyond rejection, key rotation or external ingress throttle. Browser session storage/local storage can be exposed by a compromised device. |
| Database/blob theft | App-layer encryption for employee data/files, document blobs, KYC evidence and wallet data | Key is environment supplied. KMS/HSM, rotation, separation, restore custody and encrypted backups at rest remain deployment work. |
| OpenAI/provider compromise or excess collection | Keys are server-only; image content is not logged; provider call is explicit | Data goes to configured provider. Region, retention, contract, access and incident terms must be reviewed before real PII is sent. |
| Data loss or ransomware | Passphrase-encrypted backup/restore; employee, file, document and wallet records included | Restore drill is local synthetic only. Offsite immutable backup, malware isolation, RPO/RTO and key escrow are unverified. |
| Raw KYC image over-retention | Configured age-based sweep deletes eligible blobs and removes wallet photo references; API and CLI emit audit evidence | Operator-managed scheduling must be configured. Remote S3 delete behavior, legal holds, backup copies, and deletion from provider systems are not independently verified. |

## Residual risk

This branch is not ready to make an identity verification decision on behalf of a bank. Provider adapters are unconfigured by default. Use manual review and paper fallback for unresolved checks. No deployment is performed as part of this work.

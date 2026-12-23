# Threat model

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. This records assumptions and residual risks, not real-world attack detection.

## Assets and boundaries

Employee and identity records, document/KYC images, OCR/ICR output, credentials, wallet data and audit evidence cross the browser/API, database, blob store, provider, backup and operator boundaries. Sensitive keys include JWT, application encryption, provider, database and backup credentials.

| Threat | Current control | Residual risk |
|---|---|---|
| Printed photo, replay, video or mask | One-use challenge/nonce and PAD provider interface; internal species catalogue | No live PAD provider or device attack campaign. |
| Camera injection, virtual camera, emulator or deepfake | Challenge expiry and evidence binding; camera-source/provider signals feed rules | Browser labels may be spoofed; attestation and detection are not demonstrated. |
| Document alteration or identity substitution | Encrypted evidence, OCR/ICR validation, MRZ check digits, human review and provider hooks | No connected NID, barcode/QR, production tamper or document verification provider. OCR is not authenticity evidence. |
| Duplicate identity/device/phone velocity | Configurable time windows and thresholds; server-configured branch-device exemption | Shared branches need local baseline tuning; no national or cross-institution graph. |
| Synthetic identity and agent/branch anomaly | Server-derived rule inputs over stored identity and activity data | Deterministic indicators are not a validated identity model; performance is unmeasured. |
| Cheque or payment alteration | Form validation, duplicate/velocity hooks, signature-presence flag and manual route | No MICR, core-banking, signature specimen or payment clearing provider. |
| Fraud insider or self-disposition | RBAC, maker/checker denial, audited assignment/disposition/rule updates | Institution role lifecycle and dual-control administration need review. |
| Bulk download/export | Audit events, per-user window aggregation and cooldown rule | Thresholds require an institution baseline; no measured false-positive rate or automatic containment. |
| Face mismatch or poor quality | Quality gate and manual review route | Client-supplied quality metrics; no production face matcher or FAR/FRR/BPCER set. |
| Audit rewrite | Unique sequence, SHA-256 chain, append-only controls, verification endpoint and Ed25519 anchor file | Database administrator can rewrite unanchored chain/state. Off-host custody was not operated. |
| Credential theft/guessing | Individual salted hashes, 15-minute access JWT, refresh-family reuse revocation, 30-day cap and username-plus-IP progressive limit | No MFA or edge throttle; compromised browser storage remains a risk. |
| Database/blob theft | Application encryption and encrypted backup | KMS/HSM, key rotation, custody and restore handling remain. |
| Provider exposure | Server-only credentials and no image-content logs | Real providers receive submitted images; institution-specific location/retention review is needed before live personal data. |
| Data loss/ransomware | Encrypted backup includes business, fraud, audit and session-security records | Synthetic SQLite restore only; Postgres/S3, immutable offsite copies and recovery objectives are unverified. |
| Raw image over-retention | Age-based deletion, legal-hold block, corrupt-evidence reporting and database-first commit order | Local temporary blob tests only; S3, backup copies and provider deletion unverified. |
| Offline asset failure | OCR/PDF/font assets are locally bundled | Browser network-block test could not launch because Chromium was missing. |

This branch has no live face, PAD, document, screening, identity-registry or core-banking provider. It must not be treated as an automated banking identity or fraud decision system on this evidence. Unresolved checks require human review and an institution-defined paper-assisted path.

# Security controls status

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. This checklist uses ISO/IEC 27001/27002 control themes to record current repository evidence; it is not an ISMS audit.

| Control area | Status | Evidence and remaining work |
|---|---|---|
| Server authentication; individual password salt/hash | Implemented in code; local test verified | Login endpoint, independently hashed seeded users and account API; no real operator accounts seeded |
| API permission enforcement | Implemented in code; local deny tests pass | Route-level permission dependency with `emp.*`, `docs.*`, `dig.*`, `adm.*`, `bio.verify`, wallet and KYC permissions |
| Append-only application audit | SQLite implemented and tested; PostgreSQL trigger code present, unverified | SQLite trigger rejects update/delete; event sequence and SHA-256 previous/entry hashes verified and a tamper case detected; Postgres function needs integration test in Postgres; off-host signed anchoring absent |
| JWT key outside source | Implemented in code | `JWT_SECRET` environment read; 15-minute access JWT, opaque hashed refresh token, rotation and logout/password-change revocation tested; key rotation and managed secret integration absent |
| Encryption for employee, document, KYC and wallet content | Partial | AES-GCM application encryption with `DATA_ENCRYPTION_KEY`; key versioning, rotation, KMS/HSM, operator separation and restore key recovery absent |
| OpenAI API key handling | Implemented in code | Key is read by server-side recognizer; browser calls backend; no live provider request in test |
| Image size, recognition rate, timeout and one retry | Implemented in code | Recognition API and HTTP client; proxy-level limits and distributed rate limiting absent |
| Login throttling | Implemented in local SQLite test scope | Normalized username is hashed for a persistent ten-failures-per-ten-minutes limiter; persistence across app restart passed; distributed PostgreSQL concurrency and ingress throttling are not verified |
| Least privilege and maker/checker | Partial | Server RBAC; same maker cannot check own application. Role-review procedure and dual-control administration are not implemented. |
| Multi-factor authentication | Planned | Not implemented |
| Secure headers, TLS and deployment network | Planned | Terminate TLS at trusted ingress; no deployment manifest or penetration test in this branch |
| Secure development, dependency inventory and vulnerability response | Planned | Tests are present; no dependency scan, SBOM, CI release policy or defect triage SLA |
| Supplier and data-location review | Planned | OpenAI and optional providers require institution-specific contract, region, retention and subprocessor review |
| Incident response and notification | Planned | Requires DPSL/institution ownership, contacts, evidence and rehearsal |
| Encrypted backup and restore | Implemented in code; local round-trip test passes | Passphrase-based encrypted bundle includes employee, file, document, account, settings and wallet/KYC data; offsite immutable storage and disaster recovery targets are not tested |
| Data retention and deletion | Partial | Configured KYC raw-image sweep and CLI delete expired local blobs and wallet references; synthetic deletion test passed; operator schedule, S3/MinIO, backup expiry/disposition and provider deletion coordination remain unverified |
| Monitoring and alerting | Partial | Application logs limited operational metadata; central SIEM, alerts and log export are not configured |
| External security test | Planned | No independent penetration test has been run |

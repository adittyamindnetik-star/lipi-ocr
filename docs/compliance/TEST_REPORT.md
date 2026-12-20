# Verification report (29119-style summary)

Build target: `lipi/openai-icr`. Test date: 20 December 2026 (Asia/Dhaka). Tests use temporary SQLite databases, in-memory blob storage, synthetic image bytes, ephemeral credentials and mock providers. No external production service or real OpenAI key was used.

## Executed checks

| Check | Result | Evidence |
|---|---|---|
| Backend automated suite | **PASS — 9 test cases** | `python -m unittest discover -s backend/tests -v` |
| Authentication, separate per-account salts, RBAC deny, refresh rotation/revocation and persistent rate limit | **PASS** | Viewer denied account-list and backup export; access token expires in 15 minutes; refresh rotates once; logout revokes current access; ten failures remain rate-limited after app restart |
| Audit hash chain | **PASS** | Verification succeeds on a valid chain, reports tampered entry after a synthetic `entry_hash` edit; append-only update trigger also rejects direct SQL update |
| OCR/form recognition, strict-schema failure and field correction audit | **PASS** | Stub recognition result accepted; malformed response returned 502; correction stored and `field_correction` event observed |
| Amount mismatch, NID length, mobile length, stale-date validation | **PASS** | Unit validation and form endpoint tests |
| KYC routing | **PASS in mock scope** | Expired document blocked; duplicate NID flagged; exact duplicate image-reuse signal routed to manual review; mock PAD fail and face mismatch routed safely; maker/checker self-approval denied |
| KYC raw image retention | **PASS in synthetic in-memory blob scope** | Set one-day retention, age a stored face step, run the sweep, confirm its encrypted blob and evidence reference are removed and `kyc_retention_sweep` is appended |
| Fraud domains and case management | **PASS in synthetic signal scope** | Tampered document, duplicate NID, amount mismatch, PAD photo attack and bulk-export signals created routed alerts with bilingual reasons; link relation, assignment, maker self-disposition denial, false-positive feedback, admin-only rule version and audit were exercised |
| Evidence export, wallet photo/share/revocation, and KYC audit trail | **PASS in mock scope** | JSON evidence manifest returned; encrypted photo served only to wallet owner or password-protected share; photo-view and share-access events recorded |
| Backup/restore round trip | **PASS** | Restored employee, employee file blob, digitized document blob, 4 accounts and wallet item; account API omitted salt/hash fields |
| OpenAI Responses API request | **PASS with mocked HTTP transport** | Request carried runtime model and strict JSON schema; mocked response parsed without any live API key |
| Python compilation | **PASS** | `python -m py_compile backend/app/*.py backend/tests/*.py backend/tools/*.py` |
| Inline frontend JavaScript parse | **PASS** | Extracted inline script; `node --check /tmp/lipi-inline.js` |
| PAD harness | **PASS as calculation plumbing only** | `python backend/tools/pad_evaluate.py backend/tests/fixtures/pad_synthetic.csv` |
| Browser UI flows | **NOT VERIFIED** | `/usr/bin/chromium` points to missing `/opt/codex/browsers/chromium`; the connected extension has no active browser; the cloud browser could not reach the local preview (`127.0.0.1:8877`, connection refused) and its URL policy denied the host alias. No role-login, Standard OCR, Smart fallback, form correction, KYC click-through or mobile-layout result is claimed. |

## PAD harness output

These are calculations over supplied synthetic labels, not measurements from a PAD model or real attack samples:

| Synthetic label | Attack trials | Bona fide trials | APCER output | BPCER output |
|---|---:|---:|---:|---:|
| internal_sample | 0 | 3 | n/a | 0.000 |
| printed_photo | 3 | 0 | 0.000 | n/a |
| screen_replay | 3 | 0 | 0.333 | n/a |

Do not interpret these values as product results, accuracy claims, or evidence of evaluation-level performance.

## Coverage and open defects

- Coverage percentage was not collected; no coverage instrumentation was run.
- UI sign-in by role, Standard OCR, Smart fallback, handwritten ICR, banking-form capture and correction flow remain unverified in a browser. This browser gate is still open for Muse.
- Real OpenAI inference, Bangla handwriting quality, token cost under live usage and provider retention behavior were not tested.
- No production face matcher/PAD provider is configured. Face quality uses basic client-supplied metrics; pose, occlusion, depth, virtual camera, injection and deepfake checks are not established.
- No independent APCER/BPCER, FAR/FRR, BPCER or biometric quality study was performed.
- EC/NID, sanctions/PEP/adverse-media, core banking, WebRTC video agent, BACPS, PDF/A and production sharing integrations are not connected.
- The retention sweep code was tested against an in-memory blob store, but actual local filesystem/S3 deletion, an operator-managed cron/systemd schedule, backup-copy expiry, full customer-rights workflow, complete periodic review scheduler, formal legal-hold/disposition and branch/agent productivity reporting remain unverified or incomplete.
- No PostgreSQL, S3/MinIO, deployment, disaster-recovery, accessibility audit, penetration test, bank assessment, Bangladesh Bank approval or standards laboratory assessment was performed.

## Standards and regulatory position

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. This is a design statement only. Bangladesh Bank BRPD-1 Circular No. 08 dated 11 March 2026 (effective 1 September 2026) was checked against the official source on 20 December 2026; the application has not been assessed against it. No bank approval, lab compliance, biometric accuracy, or measured Bangla ICR accuracy is claimed.

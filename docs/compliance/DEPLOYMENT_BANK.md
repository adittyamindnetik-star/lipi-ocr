# Banking deployment preparation

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. No bank approval or independent lab evaluation is represented. No deployment was performed in this work.

## Reference architecture

```mermaid
flowchart TD
  Customer["Customer or staff browser"] --> Edge["Institution TLS ingress, WAF and limits"]
  Edge --> API["Private Lipi FastAPI service"]
  API --> DB["PostgreSQL in institution network"]
  API --> Blob["S3 or MinIO in institution network"]
  API --> OpenAI["Optional external OpenAI API, subject to institution review"]
  API --> Integrations["Optional NID, screening and core-banking adapters"]
  API --> Audit["Restricted audit archive and backup destination"]
```

The application supports PostgreSQL and S3/MinIO-compatible blobs by configuration. SQLite/local files are for development. On-premises or Bangladesh-hosted infrastructure is an option for the institution to design; this repository does not create or operate it. OpenAI recognition sends the image to the configured service. A decision to use it with customer records requires region, purpose, contract, retention, transfer and security review. A self-hosted recognition provider is an extension point, not included in this branch.

## Current Bangladesh Bank reference

Bangladesh Bank's BRPD-1 Circular No. 08, “Guidelines on Electronic Know-Your-Customer (e-KYC),” dated 11 March 2026, states an effective date of 1 September 2026 and says prior e-KYC circulars/instructions on the subject are replaced. The guideline describes simplified and regular e-KYC, biometric verification options, paper-based fallback, digital profiles, screening and product-specific ceilings. This branch is not assessed against those requirements. It does not perform authoritative EC/NID checks, provide live face/fingerprint verification, enforce institution/product ceilings, implement every attempt/session rule, or file reporting for a bank.

The official Bangladesh Bank “Guideline on ICT Security, Version 4.0” is dated 2023. Bangladesh Bank also maintains BACPS V2.0/payment-system materials. Lipi has a cheque extraction template only; it has no BACPS, cheque-clearing or MICR integration. The institution must assess the current applicable security, outsourcing and cheque-processing rules for its product and deployment. The 2026 e-KYC circular and official reference pages were checked on 20 December 2026. Links:

- <https://www.bb.org.bd/mediaroom/circulars/brpd/mar112026brpd-108.pdf>
- <https://www.bb.org.bd/aboutus/regulationguideline/brpd/jun192023_ictsecurityv4.pdf>
- <https://www.bb.org.bd/mediaroom/circulars/fid/jul132023dfim08.pdf>
- <https://www.bb.org.bd/en/index.php/financialactivity/paysystems>

## e-KYC workflow gaps to resolve with the institution

- Approve tier definitions, qualifying products, transaction ceilings/turnover rules and any required reporting. The current code only stores configurable tier labels/limits; it does not enforce monetary ceilings.
- Compare the complete circular requirements with the institution's process, including consent/notice, data capture, EC/NID service, biometric method, sanctions screening, risk grading, record keeping, account-opening, and the required fallback.
- Confirm the institution's approved attempt/session limits, customer retry behavior and alternative paths. The current app does not implement a full policy-grade attempt/session counter.
- Validate the depth-sensing and real-person capture requirements with actual supported hardware and a production provider. The browser demo cannot attest a camera source or prove depth.
- Approve purpose-specific retention, deletion, legal hold, template protection, key custody and provider-side deletion. Raw KYC image deletion is implemented and locally tested when the API sweep or CLI runs; operator scheduling, remote object-store deletion, backup expiry and external-provider deletion need deployment verification.
- Evidence a human maker/checker procedure, access review, customer appeal/recapture handling and an operational decision authority.

## Security, backup and recovery readiness

- Require TLS, private network reachability, ingress image/body limits, shared rate limiting, MFA, central alerting and least-privilege operator access before a live trial.
- Place database and blobs in a selected Bangladesh/on-prem region if required by institution policy. Test network egress allowlists and provider isolation.
- Put JWT/data encryption keys in a managed secrets system. Define KMS/HSM use, rotation, separation, break-glass access and restore-key escrow.
- Send append-only audit events to a separately administered archive; validate privileged-access logs and clock synchronization.
- Set backup frequency, immutable offsite copy, encryption/passphrase custody, RPO/RTO, malware isolation and restore drills. The local synthetic round-trip test is not a disaster recovery exercise.
- Complete threat-led penetration testing, dependency review, provider due diligence, incident response rehearsal, business continuity exercise and institution-specific legal review.

## Evidence export and video session

KYC evidence export currently returns a JSON manifest with application state, step evidence, decisions and audit entries. PDF/A generation is not implemented. The video KYC route records a labelled mock state only; no WebRTC or recording provider is configured. Recording retention and consent must be decided before adding a provider.

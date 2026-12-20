# Model and provider card

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. No model performance is inferred from the software plumbing tests.

| Component | Version / source | Intended role | Evidence and limits |
|---|---|---|---|
| Fraud Detection Engine | Deterministic versioned rules in `backend/app/fraud.py`; optional score inputs from provider adapters | Explainable pass/review/block routing across document, identity, biometric, cheque, ICR and DMS signals | Synthetic unit/API inputs verify alert creation, bilingual reasons, case disposition and rule versioning. No production provider or dataset is connected. Scores and rules have **NO MEASURED FRAUD-CATCH OR FALSE-POSITIVE PERFORMANCE**; no rule output is proof of fraud. |
| Lipi AI | OpenAI Responses API; model chosen by server environment `OPENAI_MODEL` | Bangla/English OCR, handwriting ICR and banking form extraction | Mock HTTP response and endpoint schema tests only. Bangla handwriting accuracy is **UNMEASURED** pending a consented representative POC. Confidence is model-reported, not calibrated probability. |
| Standard OCR | Tesseract.js 5.1.1; bundled Bangla and English data files | On-device OCR | Existing local OCR path remains in the UI. This branch has not measured its Bangla or English accuracy. |
| Smart routing | Tesseract first; threshold from server settings; Lipi AI fallback | Reduce server calls when local confidence is adequate | No browser UI run was available in this environment. Backend mock paths and routing code were inspected; it inherits both engine limits. |
| Face quality | No face-quality model configured | Pre-match capture quality and recapture advice | Current score uses client-supplied image size, brightness and sharpness. Pose, occlusion and face presence are not validated by a model. |
| Face match | Provider interface; synthetic mock enabled only with `LIPI_MOCK_PROVIDERS=true` | 1:1 comparison | Mock verifies API threshold/manual-review plumbing only. No production matcher. FAR and FRR are **UNMEASURED**. |
| PAD/liveness | Provider interface and one-use challenge; synthetic mock is opt-in | Presentation-attack signals | No production PAD model, depth sensor integration or device attack trial. APCER/BPCER are **UNMEASURED**. Synthetic PAD CSV is only a calculation-harness input. |
| Document classifier/tamper | Provider interface; synthetic mock is opt-in | Document type and alteration signals | No production classifier or tamper detector. Uploaded selection is not independent document verification. |
| MRZ | Local check-digit parser | Passport MRZ format/check digits | Parser checks extracted text only; OCR quality and passport authenticity are not established. |
| Barcode/QR | No decoder configured | Document code extraction | Not configured. |
| NID, sanctions/PEP/adverse media, core banking | Adapter interfaces; mock results explicitly report no check performed | External authoritative verification and screening | No external provider is connected and no registry result is fabricated. |
| Video KYC | Workflow status adapter | Scheduled/recorded agent session workflow | Mock state only; no WebRTC, recording or agent operation provider. |

## Data and monitoring plan

Use consented, representative Bangla and English documents across script, handwriting style, image quality, document type and device. Keep training/tuning and evaluation data separate. Record model identifier, prompt/schema version, accepted/corrected text, field flags, reviewer outcomes and consent/retention provenance. Monitor by field/script/document type and investigate distribution changes. Do not treat model-reported confidence as accuracy.

Do not enable the production face, PAD or screening pathway until the provider version, data location/retention, population, threshold, failure route, monitoring plan and human oversight are documented. Retain only the data required by an approved purpose and schedule.

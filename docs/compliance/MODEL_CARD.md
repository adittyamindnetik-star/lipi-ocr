# Model and provider card

The Digital KYC Engine is **designed for ISO/IEC 30107-3 presentation-attack evaluation**. Software-plumbing tests do not establish model performance.

| Component | Role | Evidence and limits |
|---|---|---|
| Fraud Detection Engine | Versioned deterministic rules over document, identity, biometric, cheque, ICR and DMS inputs | Synthetic tests cover score direction, alert routing, rule save, audit and disposition. No production signal provider, representative labels or fraud-detection performance is available. |
| Lipi AI | OpenAI Responses API with backend-selected OPENAI_MODEL for OCR, ICR and forms | Mock HTTP request/schema tests only; no live provider request or provider model version used. Confidence is model-reported. Handwriting accuracy is UNMEASURED. |
| Accuracy POC | JSONL labels and field-level exact-match report | Five synthetic cases, mock-empty-output run. The run printed 0.000 values for empty mock output and UNMEASURED for real Bangla/English handwriting. Synthetic handwriting simulations are not genuine forms. |
| Standard OCR | Tesseract.js 5.1.1 with local runtime and Bangla/English data | Bundled assets exist. Browser run was blocked; no OCR quality or offline browser result measured. |
| Smart routing | Tesseract first, configured threshold, Lipi AI fallback | Implemented in UI; browser fallback was not demonstrated in this environment. |
| Face quality | No face-quality model | Client-supplied size, brightness, sharpness and optional pose estimates; face presence, occlusion and standard quality are not model-checked. |
| Face match | Provider adapter; synthetic mock only when enabled | Contract errors, timeout, low score and not-configured routes tested. No live matcher; FAR, FRR and BPCER UNMEASURED. |
| PAD/liveness | Provider adapter and one-use challenge | Mock contract tests and static-label calculation harness only. No live PAD, depth signal or device attack trial; APCER/BPCER UNMEASURED. |
| Document classifier/tamper | Provider interface | No production classifier or tamper detector. |
| MRZ/barcode/QR | Local check-digit parser; no barcode/QR decoder | Checks extracted text only; document authenticity is not established. |
| Identity registry, sanctions/PEP and core banking | Adapter interfaces; mock states say no external check | No provider is connected and no external result is fabricated. |
| Video KYC | Workflow state adapter | Mock state only; no WebRTC agent capture or recording. |

Use consented, representative Bangla and English examples across script, handwriting, image quality, document, and device. Keep tuning and evaluation sets separate. Record provider/model identifier, prompt/schema version, corrected values, field flags, reviewer outcome and consent/retention provenance. Never treat model confidence as measured accuracy.

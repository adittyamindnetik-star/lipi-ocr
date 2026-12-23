"""Explainable deterministic fraud routing; provider signals are evidence inputs."""
from __future__ import annotations

from typing import Any, Protocol


def _rule(points: int, decision: str, severity: str, en: str, bn: str) -> dict[str, Any]:
    return {"points": points, "decision": decision, "severity": severity,
            "reason_en": en, "reason_bn": bn, "enabled": True}


DEFAULT_FRAUD_RULES: dict[str, Any] = {
    "review_threshold": 25, "block_threshold": 80, "model_score_weight": 0.35,
    "signals": {
        "tampered_document": _rule(85, "block", "critical", "Document alteration signal was raised.", "নথি পরিবর্তনের সংকেত পাওয়া গেছে।"),
        "copy_move": _rule(70, "block", "high", "Copy-move image anomaly was raised.", "ছবিতে কপি-মুভ অস্বাভাবিকতা পাওয়া গেছে।"),
        "font_spacing_anomaly": _rule(45, "review", "medium", "Font or spacing inconsistency needs inspection.", "ফন্ট বা ফাঁকের অসামঞ্জস্য পর্যালোচনা করতে হবে।"),
        "texture_anomaly": _rule(50, "review", "medium", "Document texture anomaly needs inspection.", "নথির টেক্সচার অস্বাভাবিক; পর্যালোচনা প্রয়োজন।"),
        "printed_photo_document": _rule(80, "block", "high", "A printed photograph of a document was indicated.", "নথির মুদ্রিত ছবির সংকেত পাওয়া গেছে।"),
        "screen_photo_moire": _rule(70, "block", "high", "Screen capture or moiré pattern was indicated.", "স্ক্রিনের ছবি বা মোয়ারে প্যাটার্নের সংকেত পাওয়া গেছে।"),
        "expired_document": _rule(90, "block", "high", "The presented document is expired.", "উপস্থাপিত নথির মেয়াদ শেষ।"),
        "forged_indicator": _rule(95, "block", "critical", "A document forgery indicator was raised.", "জাল নথির সংকেত পাওয়া গেছে।"),
        "mrz_mismatch": _rule(85, "block", "high", "Passport MRZ check digit did not match.", "পাসপোর্টের MRZ চেক ডিজিট মেলেনি।"),
        "document_face_mismatch": _rule(70, "review", "high", "Document portrait and captured face may not match.", "নথির ছবি ও ধারণ করা মুখে অমিল থাকতে পারে।"),
        "duplicate_nid": _rule(65, "review", "high", "The NID reference is linked to another application.", "NID রেফারেন্সটি অন্য আবেদনের সঙ্গে যুক্ত।"),
        "duplicate_face": _rule(65, "review", "high", "The face reference is linked to another application.", "মুখের রেফারেন্সটি অন্য আবেদনের সঙ্গে যুক্ত।"),
        "duplicate_phone": _rule(50, "review", "medium", "The phone reference is reused across applications.", "একাধিক আবেদনে একই ফোন রেফারেন্স ব্যবহার হয়েছে।"),
        "duplicate_device": _rule(45, "review", "medium", "The device reference is reused across applications.", "একাধিক আবেদনে একই ডিভাইস রেফারেন্স ব্যবহার হয়েছে।"),
        "synthetic_identity": _rule(65, "review", "high", "Identity data combination needs human review.", "পরিচয়-তথ্যের সমন্বয় মানবীয় পর্যালোচনা প্রয়োজন।"),
        "device_velocity": _rule(55, "review", "medium", "Device activity exceeded the configured velocity rule.", "ডিভাইস কার্যক্রম নির্ধারিত সীমা অতিক্রম করেছে।"),
        "ip_velocity": _rule(50, "review", "medium", "Network activity exceeded the configured velocity rule.", "নেটওয়ার্ক কার্যক্রম নির্ধারিত সীমা অতিক্রম করেছে।"),
        "phone_velocity": _rule(55, "review", "medium", "Phone activity exceeded the configured velocity rule.", "ফোন কার্যক্রম নির্ধারিত সীমা অতিক্রম করেছে।"),
        "agent_anomaly": _rule(45, "review", "medium", "Agent activity rate differs from the configured baseline.", "এজেন্টের কার্যক্রম নির্ধারিত মান থেকে আলাদা।"),
        "branch_anomaly": _rule(45, "review", "medium", "Branch activity rate differs from the configured baseline.", "শাখার কার্যক্রম নির্ধারিত মান থেকে আলাদা।"),
        "pad_photo_attack": _rule(95, "block", "critical", "PAD provider indicated a printed-photo attack.", "PAD প্রদানকারী মুদ্রিত ছবির আক্রমণের সংকেত দিয়েছে।"),
        "pad_replay_attack": _rule(95, "block", "critical", "PAD provider indicated a replay attack.", "PAD প্রদানকারী রিপ্লে আক্রমণের সংকেত দিয়েছে।"),
        "pad_mask_attack": _rule(95, "block", "critical", "PAD provider indicated a mask attack.", "PAD প্রদানকারী মাস্ক আক্রমণের সংকেত দিয়েছে।"),
        "session_replay": _rule(95, "block", "critical", "A used or expired session challenge was presented.", "ব্যবহৃত বা মেয়াদোত্তীর্ণ সেশন চ্যালেঞ্জ উপস্থাপন করা হয়েছে।"),
        "injection_signal": _rule(90, "block", "critical", "A capture injection signal was raised.", "ক্যাপচার ইনজেকশনের সংকেত পাওয়া গেছে।"),
        "virtual_camera_signal": _rule(85, "block", "high", "A virtual camera signal was raised.", "ভার্চুয়াল ক্যামেরার সংকেত পাওয়া গেছে।"),
        "deepfake_signal": _rule(85, "block", "high", "A synthetic media signal was raised.", "কৃত্রিম মিডিয়ার সংকেত পাওয়া গেছে।"),
        "amount_mismatch": _rule(55, "review", "high", "Cheque figures and words do not agree.", "চেকের অঙ্ক ও কথায় লেখা টাকার পরিমাণ মেলেনি।"),
        "cheque_alteration": _rule(70, "review", "high", "Cheque amount, payee or date alteration needs inspection.", "চেকের অঙ্ক, প্রাপক বা তারিখে পরিবর্তন পর্যালোচনা প্রয়োজন।"),
        "duplicate_cheque": _rule(60, "review", "high", "Cheque serial/account/amount combination is duplicated.", "চেক নম্বর/হিসাব/অঙ্কের সমন্বয় পুনরাবৃত্ত হয়েছে।"),
        "stale_cheque": _rule(70, "block", "high", "Cheque date is outside the permitted validity window.", "চেকের তারিখ অনুমোদিত মেয়াদসীমার বাইরে।"),
        "postdated_cheque": _rule(50, "review", "medium", "Cheque is post-dated and requires review.", "চেকটি ভবিষ্যৎ তারিখের; পর্যালোচনা প্রয়োজন।"),
        "signature_absent": _rule(35, "review", "medium", "Signature presence was not established.", "স্বাক্ষরের উপস্থিতি নিশ্চিত হয়নি।"),
        "specimen_mismatch": _rule(65, "review", "high", "Signature specimen comparison needs human review.", "স্বাক্ষরের নমুনা তুলনা মানবীয় পর্যালোচনা প্রয়োজন।"),
        "unusual_amount": _rule(40, "review", "medium", "Amount crossed a configured review hook.", "অঙ্ক নির্ধারিত পর্যালোচনা সীমা অতিক্রম করেছে।"),
        "bulk_export_anomaly": _rule(75, "review", "high", "Bulk download/export activity crossed a configured rule.", "বাল্ক ডাউনলোড/এক্সপোর্ট কার্যক্রম নির্ধারিত সীমা অতিক্রম করেছে।"),
        "after_hours_access": _rule(30, "review", "medium", "Access occurred outside the configured business window.", "নির্ধারিত কর্মসময়-বহির্ভূত প্রবেশ ঘটেছে।"),
        "maker_checker_attempt": _rule(85, "block", "critical", "The maker attempted to perform the checker action.", "তৈরিকারী নিজেই যাচাইকারীর কাজ করার চেষ্টা করেছেন।"),
        "role_escalation_attempt": _rule(95, "block", "critical", "A role escalation attempt was recorded.", "ভূমিকা/অনুমতি বাড়ানোর চেষ্টা রেকর্ড হয়েছে।"),
        "audit_tamper_detected": _rule(100, "block", "critical", "Audit integrity verification detected a hash mismatch.", "অডিট অখণ্ডতা যাচাইয়ে হ্যাশ অমিল পাওয়া গেছে।"),
    },
}


class FraudSignalProvider(Protocol):
    def signals(self, context: dict[str, Any]) -> dict[str, Any]: ...


class MockFraudSignalProvider:
    """Development adapter that returns explicitly supplied synthetic signals."""
    def signals(self, context: dict[str, Any]) -> dict[str, Any]:
        return dict(context.get("synthetic_signals", {}))


def validate_rules(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("Rules must be an object")
    review = value.get("review_threshold", 25)
    block = value.get("block_threshold", 80)
    weight = value.get("model_score_weight", 0.35)
    signals = value.get("signals")
    if not isinstance(review, int) or not 0 <= review <= 99 or not isinstance(block, int) or not review < block <= 100:
        raise ValueError("Thresholds must be ordered integers from 0 to 100")
    if not isinstance(weight, (int, float)) or not 0 <= float(weight) <= 1:
        raise ValueError("Model score weight must be from 0 to 1")
    if not isinstance(signals, dict) or not set(signals).issubset(DEFAULT_FRAUD_RULES["signals"]):
        raise ValueError("Unknown or invalid fraud signal")
    missing = sorted(set(DEFAULT_FRAUD_RULES["signals"]) - set(signals))
    if missing:
        raise ValueError("Missing fraud signals: " + ", ".join(missing))
    normalized: dict[str, Any] = {}
    for key, rule in signals.items():
        if not isinstance(rule, dict):
            raise ValueError(f"Rule {key} must be an object")
        points, decision, severity = rule.get("points"), rule.get("decision"), rule.get("severity")
        if not isinstance(points, int) or not 0 <= points <= 100 or decision not in {"review", "block"} or severity not in {"low", "medium", "high", "critical"}:
            raise ValueError(f"Rule {key} has invalid points, decision or severity")
        en, bn = rule.get("reason_en"), rule.get("reason_bn")
        if not isinstance(en, str) or not en.strip() or not isinstance(bn, str) or not bn.strip():
            raise ValueError(f"Rule {key} needs English and Bangla reasons")
        normalized[key] = {"points": points, "decision": decision, "severity": severity,
                           "reason_en": en[:500], "reason_bn": bn[:500], "enabled": bool(rule.get("enabled", True))}
    return {"review_threshold": review, "block_threshold": block, "model_score_weight": float(weight), "signals": normalized}


def evaluate_fraud(domain: str, signals: dict[str, Any], evidence_refs: list[str], model_scores: dict[str, float], rules: dict[str, Any]) -> dict[str, Any]:
    reasons: list[dict[str, str]] = []
    score = 0
    forced_decision = "pass"
    severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    severity = "low"
    matched: list[str] = []
    for name, rule in rules["signals"].items():
        value = signals.get(name)
        active = rule.get("enabled", True) and value not in (None, False, 0, "", [], {})
        if not active:
            continue
        matched.append(name)
        score += int(rule["points"])
        if rule["decision"] == "block": forced_decision = "block"
        if severity_order[rule["severity"]] > severity_order[severity]: severity = rule["severity"]
        suffix = f" Evidence input: {str(value)[:120]}." if not isinstance(value, bool) else ""
        reasons.append({"signal": name, "en": rule["reason_en"] + suffix, "bn": rule["reason_bn"]})
    valid_models = {str(k): max(0.0, min(100.0, float(v))) for k, v in model_scores.items() if isinstance(v, (int, float))}
    if valid_models:
        model_name, model_value = max(valid_models.items(), key=lambda item: item[1])
        contribution = round(model_value * float(rules["model_score_weight"]))
        score += contribution
        if model_value > 0:
            reasons.append({"signal": "model_input", "en": f"Model input {model_name} contributed {contribution} rule points (raw input {model_value:.1f}/100).", "bn": f"মডেল ইনপুট {model_name} থেকে নিয়মে {contribution} পয়েন্ট যোগ হয়েছে (মূল ইনপুট {model_value:.1f}/১০০)।"})
    score = min(100, score)
    if forced_decision == "block" or score >= int(rules["block_threshold"]):
        decision = "block"
        if severity == "low": severity = "high"
    elif score >= int(rules["review_threshold"]):
        decision = "review"
        if severity == "low": severity = "medium"
    else:
        decision = "pass"
        reasons = [{"signal": "no_rule_hit", "en": "No configured fraud rule crossed its trigger.", "bn": "কোনো নির্ধারিত জালিয়াতি-নিয়ম সক্রিয় হয়নি।"}]
    return {"domain": domain, "score": score, "decision": decision, "severity": severity,
            "reasons": reasons, "evidence_refs": list(dict.fromkeys(str(x)[:200] for x in evidence_refs))[:100],
            "matched_signals": matched, "model_scores": valid_models}

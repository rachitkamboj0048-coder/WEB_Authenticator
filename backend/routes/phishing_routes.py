from flask import Blueprint, request
import pandas as pd

from backend.utils.feature_extractor import extract_url_features, validate_url_input
from backend.utils.model_loader import load_phishing_assets

phishing_bp = Blueprint("phishing", __name__)


@phishing_bp.route("/predict-url", methods=["POST"])
def predict_url():
    payload = request.get_json(silent=True) or {}
    url = payload.get("url", "").strip()
    if not url:
        return {"error": "Missing 'url' in request body."}, 400
    is_valid, reason = validate_url_input(url)
    if not is_valid:
        return {"error": reason}, 400

    try:
        model, scaler = load_phishing_assets()
    except FileNotFoundError as exc:
        return {"error": str(exc)}, 400

    # Enterprise Whitelist Bypassing heuristic to prevent False Positives on mega-domains
    from urllib.parse import urlparse
    parsed_domain = urlparse(url if "://" in url else "http://" + url).hostname or ""
    trusted_roots = {"google.com", "facebook.com", "youtube.com", "amazon.com",
                     "microsoft.com", "apple.com", "twitter.com", "linkedin.com", 
                     "wikipedia.org", "github.com", "netflix.com", "yahoo.com"}
    
    is_trusted = any(parsed_domain == root or parsed_domain.endswith("." + root) for root in trusted_roots)

    features = extract_url_features(url)
    
    # 1. Parameter-based Heuristic Analysis
    heuristic_threat_score = 0.0
    
    if features.get("uses_https", 0) == 0:
        heuristic_threat_score += 0.20  
    if features.get("has_ip_address", 0) == 1:
        heuristic_threat_score += 0.50  
    if features.get("url_length", 0) > 75:
        heuristic_threat_score += 0.15 
    if features.get("subdomain_count", 0) >= 3:
        heuristic_threat_score += 0.20  
    if features.get("special_char_count", 0) > 10:
        heuristic_threat_score += 0.15 
        
    heuristic_threat_score = min(1.0, heuristic_threat_score)

    # 2. AI Model Classification
    ordered = [
        features["url_length"],
        features["special_char_count"],
        features["has_ip_address"],
        features["uses_https"],
        features["subdomain_count"],
        features["domain_age_days"],
    ]

    row = pd.DataFrame([ordered], columns=[
        "url_length", "special_char_count", "has_ip_address", 
        "uses_https", "subdomain_count", "domain_age_days"
    ])
    
    transformed = scaler.transform(row) if scaler is not None else row
    pred = int(model.predict(transformed)[0])
    probs = model.predict_proba(transformed)[0]

    CLASS_LABELS = ["Benign", "Phishing", "Defacement", "Malware"]

    if len(probs) >= 4:
        ai_threat_score = 1.0 - float(probs[0])
        ai_raw_label = CLASS_LABELS[pred] if pred < len(CLASS_LABELS) else str(pred)
    else:
        ai_threat_score = float(probs[1]) if len(probs) > 1 else 0.0
        ai_raw_label = "Phishing" if ai_threat_score >= 0.5 else "Benign"

    # 3. Fuse Results (Explicit Pattern Override)
    heuristic_safe_score = 1.0 - heuristic_threat_score
    ai_safe_score = 1.0 - ai_threat_score
    max_safe_score = max(heuristic_safe_score, ai_safe_score)
    uses_https = features.get("uses_https", 0) == 1
    
    if not is_trusted and not uses_https:
        # STRICT RULE: Non-famous domains without HTTPS are automatically Malicious.
        final_label = ai_raw_label if ai_raw_label != "Benign" else "Phishing"
        # Force the threat probability above 50%
        final_prob = max(0.51, 1.0 - max_safe_score)
        eval_notes = "Heuristic Override: Lacks HTTPS on non-famous domain"
    elif is_trusted or max_safe_score > 0.40:
        # Legitimate if safe score is > 40% or it's a famous domain
        final_label = "Benign"
        final_prob = 1.0 if is_trusted else max_safe_score
        eval_notes = "Trusted Whitelist" if is_trusted else f"Proved Legit: Best safe score {max_safe_score:.2%}"
    else:
        # Fallback Malicious
        final_label = ai_raw_label if ai_raw_label != "Benign" else "Phishing"
        final_prob = 1.0 - max_safe_score
        eval_notes = f"Proved Threat: Highest safe score was poor ({max_safe_score:.2%})"

    return {
        "url": url,
        "features": features,
        "prediction": final_label,
        "probability": round(final_prob, 4),
        "model_prediction_raw": ai_raw_label,
        "heuristic_threat_score": round(heuristic_threat_score, 4),
        "ai_threat_score": round(ai_threat_score, 4),
        "eval_notes": eval_notes,
        "is_malicious": final_label != "Benign",
    }, 200

from datetime import datetime, timezone
from flask import Blueprint, jsonify, request

mock_api_bp = Blueprint("mock_api", __name__)

# In-memory mock store for standalone frontend/integration testing only
_MOCK_HISTORY = [
    {
        "id": 101,
        "analysis_type": "url",
        "input_preview": "http://192.168.1.45/secure-login/account-verification-update",
        "prediction": "phishing",
        "risk_level": "High",
        "confidence": 0.89,
        "explanation": "Multiple structural indicators commonly seen in phishing URLs were detected.",
        "indicators": [
            {
                "code": "IP_ADDRESS_HOST",
                "title": "URL uses an IP address instead of a domain name",
                "explanation": "The hostname contains a raw numeric IP address rather than an established domain."
            },
            {
                "code": "SENSITIVE_TOKEN_IN_URL",
                "title": "Account or credential-related keywords detected",
                "explanation": "The URL path includes login and verification terms."
            }
        ],
        "recommendations": [
            "Do not enter passwords or payment details on this page.",
            "Navigate to the organization by typing its known official domain directly."
        ],
        "disclaimer": "Mock API response for local frontend testing. Automated risk estimates are not a guarantee of safety.",
        "created_at": "2026-12-04 12:00:00"
    }
]
_NEXT_ID = 102


def _now_str():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@mock_api_bp.route("/api/analyze/url", methods=["POST"])
def mock_analyze_url():
    global _NEXT_ID
    payload = request.get_json(silent=True) or {}
    url = str(payload.get("url") or "").strip()

    if not url:
        return jsonify({"success": False, "error": "URL is required."}), 400
    if len(url) > 2048:
        return jsonify({"success": False, "error": "URL exceeds 2,048 character limit."}), 400

    has_ip = any(part.replace(".", "").isdigit() and len(part.split(".")) == 4 for part in url.split("/")[2:3])
    suspicious_words = any(k in url.lower() for k in ("login", "verify", "update", "secure", "account"))
    long_url = len(url) > 75

    indicators = []
    if has_ip:
        indicators.append({
            "code": "IP_ADDRESS_HOST",
            "title": "URL uses an IP address instead of a domain name",
            "explanation": "The host segment uses a numeric IP address rather than a registered domain name."
        })
    if suspicious_words:
        indicators.append({
            "code": "SENSITIVE_TOKEN_IN_URL",
            "title": "Account or verification keywords in URL",
            "explanation": "The submitted URL contains terms often used in credential-harvesting links."
        })
    if long_url:
        indicators.append({
            "code": "EXCESSIVE_URL_LENGTH",
            "title": "Unusually long URL string",
            "explanation": "Extended URLs are sometimes used to obscure the true destination."
        })

    if len(indicators) >= 2 or has_ip:
        risk_level = "High"
        prediction = "phishing"
        confidence = 0.88
    elif len(indicators) == 1:
        risk_level = "Medium"
        prediction = "suspicious"
        confidence = 0.55
    else:
        risk_level = "Low"
        prediction = "legitimate"
        confidence = 0.11

    record = {
        "id": _NEXT_ID,
        "analysis_type": "url",
        "input_preview": url[:120],
        "prediction": prediction,
        "risk_level": risk_level,
        "confidence": confidence,
        "explanation": "Mock evaluation generated from string structure heuristics without visiting the URL.",
        "indicators": indicators,
        "recommendations": [
            "Do not enter passwords, one-time codes, or payment details through unexpected links.",
            "Visit the service by typing its known official web address directly."
        ],
        "disclaimer": "Mock API response for local frontend testing. Automated risk estimates are not a guarantee of safety.",
        "created_at": _now_str()
    }
    _NEXT_ID += 1
    _MOCK_HISTORY.insert(0, record)

    return jsonify({"success": True, "data": record}), 200


@mock_api_bp.route("/api/analyze/text", methods=["POST"])
def mock_analyze_text():
    global _NEXT_ID
    payload = request.get_json(silent=True) or {}
    subject = str(payload.get("subject") or "").strip()
    text = str(payload.get("text") or "").strip()

    if not text:
        return jsonify({"success": False, "error": "Message text is required."}), 400
    if len(text) > 10000:
        return jsonify({"success": False, "error": "Message text exceeds 10,000 character limit."}), 400

    combined = f"{subject} {text}".lower()
    indicators = []
    if any(k in combined for k in ("urgent", "immediately", "suspended", "24 hours", "verify")):
        indicators.append({
            "code": "URGENT_LANGUAGE",
            "title": "Urgent or action-pressuring language detected",
            "explanation": "The text urges immediate action, which is common in social-engineering lures."
        })
    if any(k in combined for k in ("password", "credential", "verification code", "account details")):
        indicators.append({
            "code": "CREDENTIAL_REQUEST",
            "title": "Credential or account verification request detected",
            "explanation": "The message references sensitive account or authentication details."
        })

    if len(indicators) >= 2:
        risk_level = "High"
        prediction = "phishing"
        confidence = 0.91
    elif len(indicators) == 1:
        risk_level = "Medium"
        prediction = "suspicious"
        confidence = 0.57
    else:
        risk_level = "Low"
        prediction = "legitimate"
        confidence = 0.10

    preview = f"{subject}: {text}" if subject else text
    record = {
        "id": _NEXT_ID,
        "analysis_type": "text",
        "input_preview": preview[:120],
        "prediction": prediction,
        "risk_level": risk_level,
        "confidence": confidence,
        "explanation": "Mock NLP evaluation generated for local frontend integration testing.",
        "indicators": indicators,
        "recommendations": [
            "Verify the sender through official contact information rather than replying directly.",
            "Do not share passwords or verification codes in response to unexpected messages."
        ],
        "disclaimer": "Mock API response for local frontend testing. Automated risk estimates are not a guarantee of safety.",
        "created_at": _now_str()
    }
    _NEXT_ID += 1
    _MOCK_HISTORY.insert(0, record)

    return jsonify({"success": True, "data": record}), 200


@mock_api_bp.route("/api/history", methods=["GET"])
def mock_get_history():
    return jsonify({"success": True, "data": _MOCK_HISTORY}), 200


@mock_api_bp.route("/api/history/<int:record_id>", methods=["GET"])
def mock_get_single_history(record_id):
    for item in _MOCK_HISTORY:
        if item["id"] == record_id:
            return jsonify({"success": True, "data": item}), 200
    return jsonify({"success": False, "error": "Record not found."}), 404


@mock_api_bp.route("/api/history/<int:record_id>", methods=["DELETE"])
def mock_delete_single_history(record_id):
    global _MOCK_HISTORY
    before = len(_MOCK_HISTORY)
    _MOCK_HISTORY = [item for item in _MOCK_HISTORY if item["id"] != record_id]
    if len(_MOCK_HISTORY) == before:
        return jsonify({"success": False, "error": "Record not found."}), 404
    return jsonify({"success": True, "deleted_id": record_id}), 200


@mock_api_bp.route("/api/history", methods=["DELETE"])
def mock_clear_history():
    global _MOCK_HISTORY
    _MOCK_HISTORY = []
    return jsonify({"success": True, "message": "All mock history records cleared."}), 200

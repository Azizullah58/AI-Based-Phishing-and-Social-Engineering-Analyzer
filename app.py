
from urllib.parse import urlparse
import ipaddress
import pandas as pd
from flask import Flask, request, jsonify
import sqlite3
import json
import joblib
import re
from pathlib import Path
from database import init_db, save_history, get_history, delete_history, DB_PATH
from frontend.routes.pages import pages_bp

# Flask Application
app = Flask(
    __name__,
    template_folder='frontend/templates',
    static_folder='frontend/static'
)
app.register_blueprint(pages_bp)

# Initialize Database
init_db()

# Project Directory
BASE_DIR = Path(__file__).resolve().parent

# Load Email Model
email_model = joblib.load(
    BASE_DIR / "models" / "email_model.pkl"
)

email_vectorizer = joblib.load(
    BASE_DIR / "models" / "email_vectorizer.pkl"
)

print("Email Model Loaded Successfully!")

# Load URL Model
url_model_bundle = joblib.load(
    BASE_DIR / "models" / "url_model.pkl"
)

url_model = url_model_bundle['model']

print("URL Model Loaded Successfully!")


# Clean Email Text
def clean_email_text(text):
    text = text.lower()
    text = re.sub(r'\s+', ' ', text)
    return text.strip()


# Extract URL Features
def extract_url_features(url):

    url = str(url).strip()

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ''
        path = parsed.path or ''
        query = parsed.query or ''

    except ValueError:
        parsed = urlparse('')
        hostname = ''
        path = ''
        query = ''

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1

    except ValueError:
        has_ip = 0

    suspicious_words = [
        'login', 'verify', 'account', 'update',
        'secure', 'banking', 'password', 'signin',
        'confirm', 'free'
    ]

    shorteners = [
        'bit.ly', 'tinyurl.com', 't.co',
        'goo.gl', 'ow.ly'
    ]

    features = {
        'URLLength': len(url),
        'HostnameLength': len(hostname),
        'PathLength': len(path),
        'QueryLength': len(query),
        'NumDots': url.count('.'),
        'NumHyphens': url.count('-'),
        'NumDigits': sum(c.isdigit() for c in url),
        'NumSlashes': url.count('/'),
        'NumAt': url.count('@'),
        'NumQuestion': url.count('?'),
        'NumEqual': url.count('='),
        'NumUnderscore': url.count('_'),
        'NumPercent': url.count('%'),
        'NumAmpersand': url.count('&'),
        'HasHTTPS': int(parsed.scheme == 'https'),
        'HasIP': has_ip,
        'NumSubdomains': max(0, len(hostname.split('.')) - 2),
        'HasSuspiciousWord': int(
            any(word in url.lower() for word in suspicious_words)
        ),
        'HasShortener': int(
            any(word in hostname.lower() for word in shorteners)
        ),
        'HasPunycode': int('xn--' in hostname.lower()),
        'HasFragment': int(bool(parsed.fragment))
    }

    return features

# Email Analysis API
@app.route('/api/check-email', methods=['POST'])
def check_email():

    data = request.get_json(silent=True) or {}
    email_text = data.get('email', '')

    if not isinstance(email_text, str) or not email_text.strip():
        return jsonify({
            'error': 'Please provide valid email text.'
        }), 400

    cleaned_text = clean_email_text(email_text)

    email_vector = email_vectorizer.transform([cleaned_text])

    prediction = int(email_model.predict(email_vector)[0])
    probability = email_model.predict_proba(email_vector)[0]

    print("Prediction:", prediction)
    print("Class probabilities:", dict(zip(
    email_model.classes_,
    probability.round(4)
)))
    print("Email Prediction:", prediction)

    result = 'Phishing' if prediction == 1 else 'Normal'
    risk_level = 'High' if prediction == 1 else 'Low'

    # Email Indicators
    indicators = []

    if prediction == 1:
        indicators.append("Email contains suspicious content")

    if any(word in cleaned_text for word in [
        'password', 'verify', 'login'
    ]):
        indicators.append(
            "Email asks for sensitive account information"
        )

    if any(word in cleaned_text for word in [
        'free', 'prize', 'winner', 'urgent'
    ]):
        indicators.append(
            "Email contains suspicious promotional words"
        )

    # Email Recommendations
    if prediction == 1:
        recommendations = [
            "Do not click suspicious links.",
            "Do not share passwords or personal information.",
            "Verify the sender before taking action."
        ]

    else:
        recommendations = [
            "No major suspicious indicators were detected.",
            "Still verify unexpected links and sender details."
        ]

    # Save Email History
    save_history(
        'Email',
        email_text,
        result,
        risk_level,
        indicators,
        recommendations
    )

    # Email Response
    return jsonify({
        'prediction': prediction,
        'result': result,
        'risk_level': risk_level,
        'indicators': indicators,
        'recommendations': recommendations
    }), 200


# URL Analysis API
@app.route('/api/check-url', methods=['POST'])
def check_url():

    data = request.get_json(silent=True) or {}
    url = data.get('url', '')

    if not isinstance(url, str) or not url.strip():
        return jsonify({
            'error': 'Please provide a valid URL.'
        }), 400

    features = extract_url_features(url)

    feature_data = pd.DataFrame(
        [features],
        columns=url_model_bundle['feature_columns']
    )

    prediction = int(url_model.predict(feature_data)[0])

    result = 'Phishing' if prediction == 0 else 'Legitimate'
    risk_level = 'High' if prediction == 0 else 'Low'

    # URL Indicators
    indicators = []

    if features['HasIP']:
        indicators.append("URL contains an IP address")

    if features['HasHTTPS'] == 0:
        indicators.append("URL does not use HTTPS")

    if features['HasSuspiciousWord']:
        indicators.append("URL contains suspicious keywords")

    if features['HasShortener']:
        indicators.append("URL uses a shortened link")

    if features['NumSubdomains'] > 2:
        indicators.append("URL has multiple subdomains")

    # URL Recommendations
    if prediction == 0:
        recommendations = [
            "Do not open this suspicious URL.",
            "Do not enter your personal information.",
            "Verify the website through its official domain."
        ]

    else:
        recommendations = [
            "No major suspicious indicators detected.",
            "Still verify the website before sharing personal information."
        ]

    # Save URL History
    save_history(
        'URL',
        url,
        result,
        risk_level,
        indicators,
        recommendations
    )

    # URL Response
    return jsonify({
        'url': url,
        'prediction': prediction,
        'result': result,
        'risk_level': risk_level,
        'indicators': indicators,
        'recommendations': recommendations
    }), 200

@app.route('/api/history', methods=['GET'])
def history():

    records = get_history()

    history_data = []

    for record in records:
        history_data.append({
            'id': record[0],
            'type': record[1],
            'input_data': record[2],
            'prediction': record[3],
            'risk_level': record[4],
            'indicators': json.loads(record[5]),
            'recommendations': json.loads(record[6]),
            'created_at': record[7]
        })

    return jsonify(history_data), 200

@app.route('/api/history/<int:record_id>', methods=['GET'])
def history_by_id(record_id):

    records = get_history()

    for record in records:
        if record[0] == record_id:

            history_data = {
                'id': record[0],
                'type': record[1],
                'input_data': record[2],
                'prediction': record[3],
                'risk_level': record[4],
                'indicators': json.loads(record[5]),
                'recommendations': json.loads(record[6]),
                'created_at': record[7]
            }

            return jsonify(history_data), 200

    return jsonify({
        'error': 'History record not found.'
    }), 404
    
@app.route('/api/history/<int:record_id>', methods=['DELETE'])
def delete_history_by_id(record_id):

    deleted = delete_history(record_id)

    if deleted == 0:
        return jsonify({
            'error': 'History record not found.'
        }), 404

    return jsonify({
        'message': 'History deleted successfully.'
    }), 200
    
@app.route('/api/history', methods=['DELETE'])
def delete_all_history():

    conn = conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("DELETE FROM history")

    conn.commit()
    conn.close()

    return jsonify({
        'message': 'All history deleted successfully.'
    }), 200
    
# Run Flask Application
if __name__ == '__main__':
    app.run(debug=True, use_reloader=False)

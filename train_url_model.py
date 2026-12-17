import pandas as pd
import re
import ipaddress
import joblib

from urllib.parse import urlparse

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score
)

# 1. Load Dataset
data = pd.read_csv(
    "datasets/PhiUSIIL_Phishing_URL_Dataset.csv"
)

# 2. Select Required Columns
data = data[['URL', 'label']].dropna()

data = data.drop_duplicates(subset=['URL'])

# 3. URL Feature Extraction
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
            any(shortener in hostname.lower() for shortener in shorteners)
        ),
        'HasPunycode': int('xn--' in hostname.lower()),
        'HasFragment': int(bool(parsed.fragment))
    }

    return features


# 4. Create Feature Dataset
X = pd.DataFrame(
    data['URL'].apply(extract_url_features).tolist()
)

y = data['label'].astype(int)

print("Features Shape:", X.shape)
print("Target Shape:", y.shape)

# 5. Split Dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# 6. Create Models
models = {
    'Logistic Regression': Pipeline([
        ('scaler', StandardScaler()),
        ('model', LogisticRegression(max_iter=1000))
    ]),

    'Decision Tree': DecisionTreeClassifier(
        random_state=42
    ),

    'Random Forest': RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    )
}

# 7. Train and Evaluate Models
best_model = None
best_score = -1
best_name = ''

for name, model in models.items():

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    accuracy = accuracy_score(y_test, predictions)

    # Label 0 represents phishing
    phishing_f1 = f1_score(
        y_test,
        predictions,
        pos_label=0
    )

    print(f"\n{name}")
    print("Accuracy:", accuracy * 100)
    print("Phishing F1 Score:", phishing_f1)

    print("\nClassification Report:")
    print(classification_report(y_test, predictions))

    print("Confusion Matrix:")
    print(confusion_matrix(y_test, predictions))

    if phishing_f1 > best_score:
        best_score = phishing_f1
        best_model = model
        best_name = name

# 8. Save Best Model
model_bundle = {
    'model': best_model,
    'feature_columns': list(X.columns),
    'label_meaning': {
        0: 'Phishing URL',
        1: 'Legitimate URL'
    }
}

import os
os.makedirs('models', exist_ok=True)
joblib.dump(
    model_bundle,
    'models/url_model.pkl'
)

print("\nBest Model:", best_name)
print("Best Phishing F1:", best_score)
print("URL Model Saved Successfully!")

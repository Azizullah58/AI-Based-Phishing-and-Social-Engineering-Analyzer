
import pandas as pd
import joblib
import re

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "datasets"
MODEL_DIR = BASE_DIR / "models"
MODEL_DIR.mkdir(exist_ok=True)


def load_email_file(filename, label_value, text_column="body"):
    path = DATA_DIR / filename
    df = pd.read_csv(path, low_memory=False)

    subject = df["subject"].fillna("").astype(str) \
        if "subject" in df.columns else ""

    body = df[text_column].fillna("").astype(str)

    if isinstance(subject, str):
        text_data = body
    else:
        text_data = subject + " " + body

    result = pd.DataFrame({
        "email": text_data,
        "label": label_value
    })

    return result


print("Loading datasets...")

# Normal emails: label 0
normal_data = pd.concat([
    load_email_file("CEAS_08.csv", 0).query("label == 0"),
    load_email_file("Enron.csv", 0).query("label == 0"),
    load_email_file("Ling.csv", 0).query("label == 0"),
    load_email_file("SpamAssasin.csv", 0).query("label == 0")
], ignore_index=True)

# Phishing / fraud emails: label 1
phishing_data = pd.concat([
    load_email_file("Nazario.csv", 1),
    load_email_file("Nigerian_Fraud.csv", 1)
], ignore_index=True)

data = pd.concat(
    [normal_data, phishing_data],
    ignore_index=True
)

data["email"] = data["email"].fillna("").astype(str)
data["email"] = data["email"].apply(
    lambda x: re.sub(r"\s+", " ", x.lower()).strip()
)

data = data[data["email"].str.len() > 10]
data = data.drop_duplicates(subset="email")

print("\nDataset distribution:")
print(data["label"].value_counts())

X = data["email"]
y = data["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining TF-IDF...")

vectorizer = TfidfVectorizer(
    max_features=10000,
    ngram_range=(1, 2),
    sublinear_tf=True,
    min_df=2
)

X_train_vector = vectorizer.fit_transform(X_train)
X_test_vector = vectorizer.transform(X_test)

print("Training Logistic Regression...")

model = LogisticRegression(
    max_iter=1000,
    random_state=42,
    class_weight="balanced"
)

model.fit(X_train_vector, y_train)

predictions = model.predict(X_test_vector)

print("\nAccuracy:", accuracy_score(y_test, predictions))
print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    target_names=["Normal", "Phishing"]
))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

joblib.dump(model, MODEL_DIR / "email_model.pkl")
joblib.dump(vectorizer, MODEL_DIR / "email_vectorizer.pkl")

print("\nEmail Model and Vectorizer saved successfully!")

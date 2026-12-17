
import pandas as pd
import re
import joblib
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
DATASET_DIR = BASE_DIR / "datasets"
MODEL_DIR = BASE_DIR / "models"
MODEL_DIR.mkdir(exist_ok=True)


def load_data(filename, text_column, normal_label, phishing_label):
    df = pd.read_csv(DATASET_DIR / filename, low_memory=False)

    df = df[[text_column, "label"]].copy()
    df = df.dropna(subset=[text_column, "label"])

    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df.dropna(subset=["label"])

    df = df[df["label"].isin([normal_label, phishing_label])]

    df["label"] = df["label"].map({
        normal_label: 0,
        phishing_label: 1
    })

    return df.rename(columns={text_column: "email"})


print("Loading datasets...")

# Normal email examples
normal = pd.concat([
    load_data("CEAS_08.csv", "body", 0, 1).query("label == 0"),
    load_data("Enron.csv", "body", 0, 1).query("label == 0"),
    load_data("Ling.csv", "body", 0, 1).query("label == 0"),
    load_data("SpamAssasin.csv", "body", 0, 1).query("label == 0")
], ignore_index=True)

# Actual phishing and fraud examples
phishing = pd.concat([
    load_data("Nazario.csv", "body", 0, 1).query("label == 1"),
    load_data("Nigerian_Fraud.csv", "body", 0, 1).query("label == 1")
], ignore_index=True)

data = pd.concat([normal, phishing], ignore_index=True)

def clean_text(text):
    text = str(text).lower()
    text = re.sub(r"\s+", " ", text)
    return text.strip()

data["email"] = data["email"].apply(clean_text)
data = data[data["email"].str.len() > 10]
data = data.drop_duplicates(subset=["email"])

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

vectorizer = TfidfVectorizer(
    max_features=10000,
    ngram_range=(1, 2),
    min_df=2,
    sublinear_tf=True
)

X_train_vector = vectorizer.fit_transform(X_train)
X_test_vector = vectorizer.transform(X_test)

model = LogisticRegression(
    max_iter=1000,
    random_state=42
)

print("\nTraining Email Model...")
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

print("\nEmail Model Saved Successfully!")

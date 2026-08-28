"""
classifier.py
Trains a simple, fast phishing-text classifier: TF-IDF + Logistic
Regression. No GPU needed -- this trains in seconds to low-minutes
even on a modest laptop CPU.

Expects a CSV with at least a text column and a label column.
Adjust TEXT_COL / LABEL_COL below to match whichever phishing-email
dataset you downloaded -- column names vary a bit between the
different public mirrors, so open the CSV once and check first.

Needs: pip install pandas scikit-learn joblib
"""

import os
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
import joblib

TEXT_COL = "text"     # <-- change if your CSV uses a different column name
LABEL_COL = "label"   # <-- 1 = phishing, 0 = legitimate -- check your CSV's own convention

MODEL_PATH = "phishing_classifier.joblib"
VECTORIZER_PATH = "tfidf_vectorizer.joblib"

DEFAULT_CORPUS = [
    ("URGENT: Your account has been suspended. Click here immediately to verify your identity.", 1),
    ("Action required: Security alert for your bank account. Reset password now.", 1),
    ("Dear customer, click this link to update your billing information or face cancellation.", 1),
    ("Verify your account within 24 hours to prevent permanent closure.", 1),
    ("Congratulations! You won a prize. Claim your reward now by entering details.", 1),
    ("Hi Team, attached is the weekly project status report for review.", 0),
    ("Thanks for your meeting invite. I will join at 3 PM today.", 0),
    ("Here is the updated documentation for the software deployment.", 0),
    ("Please find attached the invoice for last month's services.", 0),
    ("Let us schedule a quick sync tomorrow morning to discuss the release.", 0),
]


def _build_default_model():
    df = pd.DataFrame(DEFAULT_CORPUS, columns=[TEXT_COL, LABEL_COL])
    vectorizer = TfidfVectorizer(stop_words="english")
    X_vec = vectorizer.fit_transform(df[TEXT_COL])
    model = LogisticRegression()
    model.fit(X_vec, df[LABEL_COL])
    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)
    return model, vectorizer


def train(csv_path):
    df = pd.read_csv(csv_path)
    df = df.dropna(subset=[TEXT_COL, LABEL_COL])

    X_train, X_test, y_train, y_test = train_test_split(
        df[TEXT_COL], df[LABEL_COL], test_size=0.2, random_state=42, stratify=df[LABEL_COL]
    )

    vectorizer = TfidfVectorizer(max_features=20000, stop_words="english")
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    model = LogisticRegression(max_iter=1000)
    model.fit(X_train_vec, y_train)

    preds = model.predict(X_test_vec)
    print("Accuracy:", accuracy_score(y_test, preds))
    print(classification_report(y_test, preds))

    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)
    print(f"Saved {MODEL_PATH} and {VECTORIZER_PATH}")


def load():
    if not os.path.exists(MODEL_PATH) or not os.path.exists(VECTORIZER_PATH):
        return _build_default_model()
    model = joblib.load(MODEL_PATH)
    vectorizer = joblib.load(VECTORIZER_PATH)
    return model, vectorizer


def classify_text(text, model=None, vectorizer=None):
    """Returns a phishing probability between 0 and 1."""
    if model is None or vectorizer is None:
        model, vectorizer = load()
    vec = vectorizer.transform([text])
    prob = model.predict_proba(vec)[0][1]  # probability of the "phishing" class
    return float(prob)


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        train(sys.argv[1])
    else:
        print("Usage: python classifier.py path/to/dataset.csv")

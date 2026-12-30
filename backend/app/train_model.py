"""Train optional email classifier from a CSV with columns `text,label`.

Run: PHISHING_DATASET=path/to/emails.csv python -m app.train_model
Labels must be `phishing` or `legitimate`. Keep datasets private and appropriately licensed.
"""
import os
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

source = os.environ.get("PHISHING_DATASET")
if not source or not os.path.isfile(source):
    raise SystemExit("Set PHISHING_DATASET to a CSV containing text,label columns.")
data = pd.read_csv(source)
if not {"text", "label"}.issubset(data.columns):
    raise SystemExit("Dataset must contain text and label columns.")
data = data.dropna(subset=["text", "label"])
if set(data.label.astype(str).str.lower()) != {"phishing", "legitimate"}:
    raise SystemExit("Include both phishing and legitimate labels.")
pipeline = Pipeline([("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=50_000, stop_words="english")), ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced"))])
pipeline.fit(data.text.astype(str), data.label.astype(str).str.lower())
joblib.dump(pipeline, os.path.join(os.path.dirname(__file__), "email_model.joblib"))
print(f"Saved model trained on {len(data)} rows.")

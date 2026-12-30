"""Usage: python train.py urls.csv   (columns: url,label  where 1 = phishing, 0 = safe)"""
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

df = pd.read_csv(sys.argv[1]).dropna(subset=["url", "label"]).drop_duplicates("url")
X = df["url"].str.strip().str.lower()
y = df["label"].astype(int)
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

model = make_pipeline(
    TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=100_000),
    LogisticRegression(max_iter=1000, class_weight="balanced"),
)
model.fit(X_train, y_train)
print(classification_report(y_test, model.predict(X_test)))
joblib.dump(model, Path(__file__).with_name("model.pkl"))
print("Saved model.pkl. Restart the server to use it.")

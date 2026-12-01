"""
Machine Learning Training Pipeline for the Phishing Email Detection System.

Loads a CSV dataset, cleans duplicates and missing records, builds TF-IDF
features, trains a Scikit-learn classifier, evaluates on a held-out stratified
test split, and persists the trained artifacts with Joblib.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB

from analyzer import build_email_document, clean_text

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET_PATH = BASE_DIR / "dataset" / "emails.csv"
MODEL_DIR = BASE_DIR / "model"
MODEL_PATH = MODEL_DIR / "phishing_model.pkl"
VECTORIZER_PATH = MODEL_DIR / "tfidf_vectorizer.pkl"
METRICS_PATH = MODEL_DIR / "metrics.json"


def _normalize_label(value: Any) -> int | None:
    """Map common phishing/safe label formats to binary integers (1=Phishing, 0=Safe)."""
    if pd.isna(value):
        return None
    text = str(value).strip().lower()
    if text in {"1", "1.0", "phishing", "phishing email", "spam", "malicious", "true"}:
        return 1
    if text in {"0", "0.0", "safe", "safe email", "legitimate", "ham", "benign", "false"}:
        return 0
    return None


def load_and_clean_dataset(csv_path: Path) -> tuple[pd.DataFrame, dict[str, int]]:
    """Load CSV dataset, standardize columns, and remove missing/duplicate records."""
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset not found at {csv_path}")

    df = pd.read_csv(csv_path, encoding="utf-8", on_bad_lines="skip")
    raw_rows = len(df)

    # Normalize column names case-insensitively
    col_map = {c.strip().lower(): c for c in df.columns}

    label_col = None
    for candidate in ("label", "email type", "type", "class", "target", "is_phishing"):
        if candidate in col_map:
            label_col = col_map[candidate]
            break
    if label_col is None:
        raise ValueError(
            "CSV must contain a label column (e.g., 'label', 'Email Type', 'class', or 'target')."
        )

    if {"subject", "body"}.issubset(col_map.keys()):
        subj_series = df[col_map["subject"]].fillna("").astype(str)
        sender_series = (
            df[col_map["sender"]].fillna("").astype(str)
            if "sender" in col_map
            else pd.Series([""] * len(df), index=df.index)
        )
        body_series = df[col_map["body"]].fillna("").astype(str)
        documents = [
            build_email_document(s, snd, b)
            for s, snd, b in zip(subj_series, sender_series, body_series)
        ]
    else:
        text_col = None
        for candidate in ("email text", "text", "text_combined", "content", "message", "body"):
            if candidate in col_map:
                text_col = col_map[candidate]
                break
        if text_col is None:
            raise ValueError(
                "CSV must contain either ('subject', 'body') or a text column ('Email Text', 'text', 'body')."
            )
        documents = [clean_text(t) for t in df[text_col].fillna("").astype(str)]

    cleaned = pd.DataFrame({
        "document": documents,
        "target": df[label_col].apply(_normalize_label),
    })

    # Drop empty text or unmapped/missing labels
    cleaned["document"] = cleaned["document"].str.strip()
    cleaned = cleaned[cleaned["document"].str.len() > 0]
    cleaned = cleaned.dropna(subset=["target"]).copy()
    cleaned["target"] = cleaned["target"].astype(int)
    after_missing = len(cleaned)
    missing_removed = raw_rows - after_missing

    # Remove duplicate email documents
    cleaned = cleaned.drop_duplicates(subset=["document"]).reset_index(drop=True)
    duplicates_removed = after_missing - len(cleaned)

    if len(cleaned) < 20:
        raise ValueError("Dataset too small after cleaning (need at least 20 valid samples).")
    if cleaned["target"].nunique() < 2:
        raise ValueError("Dataset must contain both phishing (1) and safe (0) examples.")

    stats = {
        "raw_records": int(raw_rows),
        "missing_or_invalid_removed": int(missing_removed),
        "duplicates_removed": int(duplicates_removed),
        "clean_records": int(len(cleaned)),
        "phishing_records": int((cleaned["target"] == 1).sum()),
        "safe_records": int((cleaned["target"] == 0).sum()),
    }
    return cleaned, stats


def _extract_top_features(
    vectorizer: TfidfVectorizer,
    model: LogisticRegression | MultinomialNB,
    top_n: int = 12,
) -> dict[str, list[dict[str, Any]]]:
    """Extract top influential n-grams driving phishing vs safe predictions."""
    feature_names = np.array(vectorizer.get_feature_names_out())
    if hasattr(model, "coef_"):
        weights = model.coef_[0]
    elif hasattr(model, "feature_log_prob_"):
        weights = model.feature_log_prob_[1] - model.feature_log_prob_[0]
    else:
        return {"phishing": [], "safe": []}

    top_phishing_idx = np.argsort(weights)[-top_n:][::-1]
    top_safe_idx = np.argsort(weights)[:top_n]

    return {
        "phishing": [
            {"term": str(feature_names[i]), "weight": round(float(weights[i]), 4)}
            for i in top_phishing_idx
        ],
        "safe": [
            {"term": str(feature_names[i]), "weight": round(float(abs(weights[i])), 4)}
            for i in top_safe_idx
        ],
    }


def train_and_evaluate(
    dataset_path: Path = DEFAULT_DATASET_PATH,
    model_type: str = "logistic",
) -> dict[str, Any]:
    """Train the TF-IDF + classifier pipeline, evaluate on test split, and save artifacts."""
    df, dataset_stats = load_and_clean_dataset(dataset_path)

    X_train, X_test, y_train, y_test = train_test_split(
        df["document"],
        df["target"],
        test_size=0.20,
        random_state=42,
        stratify=df["target"],
    )

    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=5000,
        stop_words="english",
        sublinear_tf=True,
        min_df=2,
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    if model_type == "nb":
        classifier: LogisticRegression | MultinomialNB = MultinomialNB(alpha=0.5)
        algorithm_name = "Multinomial Naive Bayes"
    else:
        classifier = LogisticRegression(
            max_iter=1000,
            C=1.5,
            class_weight="balanced",
            random_state=42,
        )
        algorithm_name = "Logistic Regression"

    classifier.fit(X_train_vec, y_train)
    y_pred = classifier.predict(X_test_vec)

    # Also train baseline comparison model on the exact same split for transparency
    baseline_model = (
        MultinomialNB(alpha=0.5)
        if model_type != "nb"
        else LogisticRegression(max_iter=1000, C=1.5, class_weight="balanced", random_state=42)
    )
    baseline_name = "Multinomial Naive Bayes" if model_type != "nb" else "Logistic Regression"
    baseline_model.fit(X_train_vec, y_train)
    baseline_pred = baseline_model.predict(X_test_vec)

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0][0]), int(cm[0][1]), int(cm[1][0]), int(cm[1][1]))

    report_dict = classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=["Safe", "Phishing"],
        output_dict=True,
        zero_division=0,
    )

    metrics: dict[str, Any] = {
        "algorithm": algorithm_name,
        "vectorizer": "TF-IDF (1-2 n-grams, max_features=5000)",
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "dataset_file": dataset_path.name,
        "dataset": dataset_stats,
        "split": {
            "train_size": int(len(X_train)),
            "test_size": int(len(X_test)),
            "test_ratio": 0.20,
            "vocabulary_size": int(len(vectorizer.vocabulary_)),
        },
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "confusion_matrix": {
            "labels": ["Safe", "Phishing"],
            "matrix": [[tn, fp], [fn, tp]],
            "true_negative": tn,
            "false_positive": fp,
            "false_negative": fn,
            "true_positive": tp,
        },
        "classification_report": {
            key: {
                "precision": round(float(val["precision"]), 4),
                "recall": round(float(val["recall"]), 4),
                "f1_score": round(float(val["f1-score"]), 4),
                "support": int(val["support"]),
            }
            for key, val in report_dict.items()
            if isinstance(val, dict)
        },
        "comparison_baseline": {
            "algorithm": baseline_name,
            "accuracy": round(float(accuracy_score(y_test, baseline_pred)), 4),
            "precision": round(float(precision_score(y_test, baseline_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, baseline_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, baseline_pred, zero_division=0)), 4),
        },
        "top_features": _extract_top_features(vectorizer, classifier),
    }

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(classifier, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Train Phishing Email Detection ML model.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET_PATH,
        help="Path to CSV email dataset (default: dataset/emails.csv)",
    )
    parser.add_argument(
        "--model-type",
        choices=("logistic", "nb"),
        default="logistic",
        help="Classifier algorithm: 'logistic' (Logistic Regression) or 'nb' (Multinomial Naive Bayes)",
    )
    args = parser.parse_args()

    metrics = train_and_evaluate(args.dataset, args.model_type)
    print(f"Model trained: {metrics['algorithm']}")
    print(f"Dataset records: {metrics['dataset']['clean_records']} clean "
          f"({metrics['dataset']['phishing_records']} phishing, {metrics['dataset']['safe_records']} safe)")
    print(f"Train/Test split: {metrics['split']['train_size']} / {metrics['split']['test_size']}")
    print(f"Accuracy : {metrics['accuracy'] * 100:.2f}%")
    print(f"Precision: {metrics['precision'] * 100:.2f}%")
    print(f"Recall   : {metrics['recall'] * 100:.2f}%")
    print(f"F1-Score : {metrics['f1_score'] * 100:.2f}%")
    print(f"Confusion Matrix (Safe=0, Phishing=1): {metrics['confusion_matrix']['matrix']}")
    print(f"Saved model to: {MODEL_PATH}")
    print(f"Saved vectorizer to: {VECTORIZER_PATH}")
    print(f"Saved evaluation metrics to: {METRICS_PATH}")


if __name__ == "__main__":
    main()

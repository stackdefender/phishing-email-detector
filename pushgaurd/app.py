"""
Flask Backend Application for the Phishing Email Detection System.

Provides web routes for the cybersecurity dashboard and JSON REST APIs for
ML-powered email classification, static URL analysis, model evaluation metrics,
and SQLite-backed analysis history.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
from flask import Flask, g, jsonify, render_template, request

from analyzer import (
    analyze_urls,
    extract_email_features,
    extract_urls,
    is_valid_email_format,
)
from train_model import (
    METRICS_PATH,
    MODEL_PATH,
    VECTORIZER_PATH,
    train_and_evaluate,
)

BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = DATABASE_DIR / "history.db"
MAX_TEXT_LENGTH = 50_000

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False


class ModelManager:
    """Lazy-loads and caches the Joblib-serialized ML model, vectorizer, and metrics."""

    def __init__(self) -> None:
        self.model: Any = None
        self.vectorizer: Any = None
        self.metrics: dict[str, Any] = {}

    def ensure_loaded(self) -> None:
        if self.model is None or self.vectorizer is None:
            if not MODEL_PATH.exists() or not VECTORIZER_PATH.exists() or not METRICS_PATH.exists():
                train_and_evaluate()
            self.model = joblib.load(MODEL_PATH)
            self.vectorizer = joblib.load(VECTORIZER_PATH)
            self.metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))

    def reload_metrics(self) -> dict[str, Any]:
        self.ensure_loaded()
        self.metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
        return self.metrics


model_manager = ModelManager()


def get_db() -> sqlite3.Connection:
    """Return a per-request SQLite connection with Row factory enabled."""
    if "db" not in g:
        DATABASE_DIR.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(DATABASE_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_exc: BaseException | None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Initialize SQLite schema for persisted email analysis history."""
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DATABASE_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                subject TEXT NOT NULL,
                sender TEXT NOT NULL,
                body_preview TEXT NOT NULL,
                prediction TEXT NOT NULL,
                confidence REAL NOT NULL,
                phishing_probability REAL NOT NULL,
                url_count INTEGER NOT NULL DEFAULT 0,
                suspicious_url_count INTEGER NOT NULL DEFAULT 0,
                keyword_count INTEGER NOT NULL DEFAULT 0,
                keywords_json TEXT NOT NULL DEFAULT '[]',
                urls_json TEXT NOT NULL DEFAULT '[]',
                analyzed_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


@app.before_request
def handle_cors_preflight():
    """Respond cleanly to browser CORS preflight requests on API routes."""
    if request.method == "OPTIONS" and request.path.startswith("/api/"):
        return ("", 204)
    return None


@app.after_request
def add_security_headers(response):
    """Apply baseline HTTP security headers and API CORS headers for GitHub Pages clients."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if request.path.startswith("/api/"):
        allowed_origin = os.environ.get("CORS_ORIGIN", "*")
        response.headers["Access-Control-Allow-Origin"] = allowed_origin
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


# ---------------------------------------------------------------------------
# Web Page Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html", active_page="dashboard")


@app.route("/dashboard")
def dashboard_page():
    return render_template("index.html", active_page="dashboard")


@app.route("/scanner")
def scanner_page():
    return render_template("index.html", active_page="scanner")


@app.route("/url-analyzer")
def url_analyzer_page():
    return render_template("index.html", active_page="url_analyzer")


@app.route("/performance")
def performance_page():
    return render_template("index.html", active_page="performance")


@app.route("/history")
def history_page():
    return render_template("index.html", active_page="history")


@app.route("/about")
def about_page():
    return render_template("index.html", active_page="about")


# ---------------------------------------------------------------------------
# JSON API Endpoints
# ---------------------------------------------------------------------------

@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """Classify an email using the trained TF-IDF + Scikit-learn model and extract URL/keyword features."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    subject = str(payload.get("subject") or "").strip()
    sender = str(payload.get("sender") or "").strip()
    body = str(payload.get("body") or "").strip()

    if not subject and not body:
        return jsonify({"error": "Please provide an email subject or email body to analyze."}), 400
    if not body:
        return jsonify({"error": "Email body cannot be empty."}), 400
    if len(subject) > 500 or len(sender) > 320 or len(body) > MAX_TEXT_LENGTH:
        return jsonify({"error": "Input exceeds maximum allowed character length."}), 400
    if sender and not is_valid_email_format(sender):
        return jsonify({"error": "Sender email address format appears invalid (expected name@domain.tld)."}), 400

    model_manager.ensure_loaded()
    features = extract_email_features(subject, sender, body)

    if not features["document_text"]:
        return jsonify({"error": "Email does not contain analyzable text content."}), 400

    vectorized = model_manager.vectorizer.transform([features["document_text"]])
    pred_class = int(model_manager.model.predict(vectorized)[0])

    if hasattr(model_manager.model, "predict_proba"):
        probs = model_manager.model.predict_proba(vectorized)[0]
        safe_prob = round(float(probs[0]) * 100, 2)
        phishing_prob = round(float(probs[1]) * 100, 2)
    else:
        phishing_prob = 100.0 if pred_class == 1 else 0.0
        safe_prob = 100.0 - phishing_prob

    prediction = "Phishing" if pred_class == 1 else "Safe"
    confidence = phishing_prob if pred_class == 1 else safe_prob
    analyzed_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    url_summary = features["url_analysis"]
    keyword_summary = features["keywords"]
    display_subject = subject or "(No Subject)"
    display_sender = sender or "(Not Provided)"
    preview = re.sub(r"\s+", " ", body)[:180]

    db = get_db()
    cursor = db.execute(
        """
        INSERT INTO analysis_history (
            subject, sender, body_preview, prediction, confidence,
            phishing_probability, url_count, suspicious_url_count,
            keyword_count, keywords_json, urls_json, analyzed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            display_subject,
            display_sender,
            preview,
            prediction,
            confidence,
            phishing_prob,
            url_summary["total_urls"],
            url_summary["suspicious_count"],
            keyword_summary["total_matches"],
            json.dumps(keyword_summary["keywords"]),
            json.dumps([u["url"] for u in url_summary["urls"]]),
            analyzed_at,
        ),
    )
    db.commit()

    return jsonify({
        "id": cursor.lastrowid,
        "prediction": prediction,
        "is_phishing": pred_class == 1,
        "confidence": confidence,
        "phishing_probability": phishing_prob,
        "safe_probability": safe_prob,
        "subject": display_subject,
        "sender": display_sender,
        "analyzed_at": analyzed_at,
        "model_info": {
            "algorithm": model_manager.metrics.get("algorithm", "Logistic Regression"),
            "vectorizer": model_manager.metrics.get("vectorizer", "TF-IDF"),
        },
        "textual_features": {
            "character_count": features["character_count"],
            "word_count": features["word_count"],
            "exclamation_count": features["exclamation_count"],
            "uppercase_ratio": features["uppercase_ratio"],
            "sender_domain": features["sender_domain"] or "N/A",
        },
        "keywords": keyword_summary,
        "url_analysis": url_summary,
    })


@app.route("/api/analyze-url", methods=["POST"])
def api_analyze_url():
    """Perform static security analysis on one or more user-supplied URLs."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON request body."}), 400

    raw_input = str(payload.get("url") or payload.get("urls") or "").strip()
    if not raw_input:
        return jsonify({"error": "Please enter at least one URL or domain to analyze."}), 400
    if len(raw_input) > 10_000:
        return jsonify({"error": "URL input exceeds maximum allowed length."}), 400

    extracted = extract_urls(raw_input)
    if not extracted:
        # Support direct single-URL or bare domain entry such as example.com/login
        candidates = [line.strip() for line in raw_input.splitlines() if line.strip()]
        valid_candidates = [
            c for c in candidates
            if re.match(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*://)?[a-zA-Z0-9.-]+\.[a-zA-Z0-9.-]+(?::\d+)?(?:/.*)?$", c)
        ]
        if not valid_candidates:
            return jsonify({"error": "No valid URLs or domain names were detected in the input."}), 400
        extracted = valid_candidates

    summary = analyze_urls(extracted)
    return jsonify(summary)


@app.route("/api/dashboard", methods=["GET"])
def api_dashboard():
    """Return live dashboard statistics from SQLite history and real model metrics."""
    metrics = model_manager.reload_metrics()
    db = get_db()

    counts = db.execute(
        """
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN prediction = 'Phishing' THEN 1 ELSE 0 END), 0) AS phishing,
            COALESCE(SUM(CASE WHEN prediction = 'Safe' THEN 1 ELSE 0 END), 0) AS safe,
            COALESCE(AVG(confidence), 0) AS avg_confidence
        FROM analysis_history
        """
    ).fetchone()

    recent_rows = db.execute(
        """
        SELECT id, subject, sender, prediction, confidence, url_count,
               suspicious_url_count, keyword_count, analyzed_at
        FROM analysis_history
        ORDER BY id DESC
        LIMIT 8
        """
    ).fetchall()

    return jsonify({
        "total_emails": int(counts["total"]),
        "phishing_detected": int(counts["phishing"]),
        "safe_detected": int(counts["safe"]),
        "avg_confidence": round(float(counts["avg_confidence"]), 1),
        "model_accuracy": round(float(metrics.get("accuracy", 0.0)) * 100, 2),
        "algorithm": metrics.get("algorithm", "Logistic Regression"),
        "dataset_size": metrics.get("dataset", {}).get("clean_records", 0),
        "recent_history": [dict(row) for row in recent_rows],
    })


@app.route("/api/model-performance", methods=["GET"])
def api_model_performance():
    """Return real evaluation metrics, confusion matrix, and classification report."""
    metrics = model_manager.reload_metrics()
    return jsonify(metrics)


@app.route("/api/history", methods=["GET"])
def api_get_history():
    """Fetch stored email analysis records with optional classification and text filters."""
    filter_label = (request.args.get("filter") or "").strip().lower()
    search_query = (request.args.get("q") or "").strip()

    query = (
        "SELECT id, subject, sender, body_preview, prediction, confidence, "
        "phishing_probability, url_count, suspicious_url_count, keyword_count, "
        "keywords_json, urls_json, analyzed_at FROM analysis_history WHERE 1=1"
    )
    params: list[Any] = []

    if filter_label in {"phishing", "safe"}:
        query += " AND LOWER(prediction) = ?"
        params.append(filter_label)

    if search_query:
        query += " AND (LOWER(subject) LIKE ? OR LOWER(sender) LIKE ? OR LOWER(body_preview) LIKE ?)"
        like_term = f"%{search_query.lower()}%"
        params.extend([like_term, like_term, like_term])

    query += " ORDER BY id DESC"

    db = get_db()
    rows = db.execute(query, params).fetchall()
    records = []
    for row in rows:
        item = dict(row)
        item["keywords"] = json.loads(item.pop("keywords_json") or "[]")
        item["urls"] = json.loads(item.pop("urls_json") or "[]")
        records.append(item)

    return jsonify({"count": len(records), "records": records})


@app.route("/api/history", methods=["DELETE"])
def api_clear_history():
    """Delete all stored email analysis records from SQLite."""
    db = get_db()
    cursor = db.execute("DELETE FROM analysis_history")
    db.commit()
    return jsonify({
        "status": "cleared",
        "deleted_count": int(cursor.rowcount),
    })


with app.app_context():
    init_db()
    model_manager.ensure_loaded()


if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0" if "PORT" in os.environ else "127.0.0.1")
    port = int(os.environ.get("PORT", 5000))
    app.run(host=host, port=port, debug=False)

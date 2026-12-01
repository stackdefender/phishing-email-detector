# PhishGuard AI — Phishing Email Detection System Using Machine Learning

A full-stack cybersecurity web application that detects phishing and legitimate emails using **Scikit-learn (TF-IDF + Logistic Regression)**, **Flask**, **SQLite**, and a modern dark-navy cybersecurity interface.

---

## 1. Project Overview

Phishing remains one of the primary initial-access vectors in cybersecurity incidents, relying on urgency cues, brand impersonation, credential harvesting forms, and deceptive links. **PhishGuard AI** combines supervised Natural Language Processing (NLP) with static URL threat intelligence to classify emails as **Phishing** or **Safe**, compute confidence scores, highlight suspicious indicators, and track scan history.

---

## 2. Objectives

- Build an end-to-end, real machine learning pipeline using **Scikit-learn**, **Pandas**, and **NumPy** (no simulated predictions or hardcoded accuracy).
- Extract textual features, suspicious phishing keywords, and URL-level risk indicators safely offline.
- Expose a clean **Flask** REST API backed by **SQLite** persistence.
- Present live scan analytics, graphical confusion matrix evaluation, and forensic breakdowns in a responsive cybersecurity console.
- Treat all email and URL inputs as **untrusted data** (no external HTTP requests, no DNS resolution, and strict XSS escaping).

---

## 3. Technologies Used

- **Backend:** Python 3, Flask, SQLite3
- **Machine Learning:** Scikit-learn (`TfidfVectorizer`, `LogisticRegression`, `MultinomialNB`), Pandas, NumPy, Joblib
- **Frontend:** HTML5, CSS3, Vanilla JavaScript, HTML5 Canvas Data Visualizations

---

## 4. Machine Learning Methodology

1. **Dataset Loading & Cleaning (`train_model.py`):**
   - Loads CSV email records, normalizes column names and labels (`1 = Phishing`, `0 = Safe`), strips HTML tags, drops missing/invalid rows, and removes duplicates.
2. **Stratified Train/Test Split:**
   - Splits the cleaned corpus into **80% training** and **20% testing** sets with `stratify=y` and `random_state=42`.
3. **TF-IDF Feature Extraction:**
   - Fits a `TfidfVectorizer(ngram_range=(1, 2), max_features=5000, stop_words="english", sublinear_tf=True, min_df=2)` strictly on the training split to prevent data leakage.
4. **Classification & Model Persistence:**
   - Trains a balanced `LogisticRegression` classifier (and benchmarks `MultinomialNB` on the same split for comparison).
   - Evaluates real **Accuracy**, **Precision**, **Recall**, **F1-Score**, **Confusion Matrix**, and **Classification Report** on the held-out test set.
   - Persists `model/phishing_model.pkl`, `model/tfidf_vectorizer.pkl`, and `model/metrics.json` via **Joblib**.

---

## 5. Dataset Information & Source

- **Included Sample Dataset:** `dataset/emails.csv` — a curated, balanced dataset of phishing and legitimate (`safe`) emails modeled after public phishing corpora (such as the Kaggle Phishing Email Dataset, CEAS-08, Enron Ham, and SpamAssassin patterns), covering credential harvesting, BEC/wire fraud, delivery scams, legitimate bank/GitHub notifications, and academic/workplace emails.
- **Custom / Public CSV Support:** `train_model.py` supports dropping in any public CSV dataset using `--dataset path/to/file.csv` (automatically detecting `subject`/`sender`/`body`/`label`, `Email Text`/`Email Type`, or `text`/`label` columns).

---

## 6. Key Features

- **Dashboard:** Live KPI cards (Total Analyzed, Phishing Detected, Safe Detected, Model Accuracy), detection distribution donut chart, and recent scan history from SQLite.
- **Email Scanner:** Inspect Subject, Sender, and Body; run real ML prediction + confidence meter; highlight suspicious keywords and URLs safely; inspect per-URL risk flags.
- **URL Analyzer:** Dedicated static URL inspector detecting IP-based URLs, URL shorteners (`bit.ly`, `tinyurl.com`, etc.), missing HTTPS, punycode (`xn--`), suspicious TLDs, and brand impersonation.
- **Model Performance:** Real test-set Accuracy, Precision, Recall, F1-Score, graphical Confusion Matrix visualization, full Classification Report, and top learned TF-IDF indicators.
- **Analysis History:** Searchable and filterable SQLite log with inspection modal and one-click history clearing (`DELETE /api/history`).

---

## 7. Project Structure

```text
pushgaurd/
├── app.py                     # Flask application & REST API endpoints
├── analyzer.py                # Static URL analysis, keyword detection & feature extraction
├── train_model.py             # ML preprocessing, training, evaluation & Joblib export
├── requirements.txt           # Python dependencies
├── README.md                  # Project documentation
├── dataset/
│   └── emails.csv             # Curated phishing & legitimate email dataset
├── model/
│   ├── phishing_model.pkl     # Trained Scikit-learn classifier
│   ├── tfidf_vectorizer.pkl   # Fitted TF-IDF vectorizer
│   └── metrics.json           # Held-out test evaluation metrics
├── database/
│   └── history.db             # SQLite database for scan history
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── dashboard.html
│   ├── scanner.html
│   ├── url_analyzer.html
│   ├── performance.html
│   ├── history.html
│   └── about.html
└── static/
    ├── css/style.css
    ├── js/main.js
    └── images/shield-logo.svg
```

---

## 8. Installation & Running the Application

### Prerequisites
- Python 3.10+ installed

### Step 1: Create a virtual environment & install dependencies
```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

### Step 2: Train the Machine Learning Model
```bash
python train_model.py
```
*(Optional: train on another CSV dataset or use Multinomial Naive Bayes)*
```bash
python train_model.py --dataset dataset/emails.csv --model-type nb
```

### Step 3: Start the Flask Web Application
```bash
python app.py
```
Open your browser and navigate to:
`http://127.0.0.1:5000`

---

## 9. Deployment (GitHub Pages + Render)

### Frontend on GitHub Pages
1. Push this repository (including root `index.html` and `static/`) to GitHub (e.g. `phishing-email-detector`).
2. Enable **GitHub Pages** in repository **Settings → Pages** using branch `main` and folder `/ (root)`.
3. All assets use relative `./static/...` paths compatible with `https://<username>.github.io/phishing-email-detector/`.
4. Set your deployed Render backend URL either by editing `window.PHISHGUARD_CONFIG.apiBaseUrl` in `index.html` or clicking **Backend API** in the top bar at runtime.

### Backend on Render
1. Create a **Web Service** on Render pointing to this repository.
2. **Build Command:** `pip install -r requirements.txt && python train_model.py`
3. **Start Command:** `gunicorn app:app`
4. *(Optional)* Set `CORS_ORIGIN` env var to `https://<username>.github.io` (defaults to `*`).

---

## 10. API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/analyze` | Classify email using trained ML model, extract URLs & keywords, save to SQLite |
| `POST` | `/api/analyze-url` | Static security analysis of one or more URLs |
| `GET` | `/api/dashboard` | Live SQLite scan totals, recent records, and real model accuracy |
| `GET` | `/api/model-performance` | Real test metrics, confusion matrix, classification report, and top features |
| `GET` | `/api/history` | Retrieve stored email analysis records (supports `?filter=` and `?q=`) |
| `DELETE` | `/api/history` | Clear all records from SQLite analysis history |

---

## 10. Screenshots

Run the application locally (`python app.py`) and capture screenshots of the following views for your internship report:
- **Dashboard:** KPI cards, Donut chart, and Recent Analysis History
- **Email Scanner:** Phishing prediction verdict, confidence meter, and highlighted keywords/URLs
- **URL Analyzer:** Static risk flags (IP URL, shortener, missing HTTPS)
- **Model Performance:** Confusion Matrix chart and Classification Report

---

## 11. Future Enhancements

- Support `.eml` / `.msg` raw email file uploads with MIME header & SPF/DKIM/DMARC authentication parsing.
- Train on larger multi-million-row public corpora (Enron + Nazario Phishing Corpus) with cross-validation hyperparameter tuning.
- Add optional SHAP / LIME token-level attribution charts for individual email predictions.
- Export forensic scan reports to PDF/CSV for SOC analyst handoff.

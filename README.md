# 🛡️ PhishGuard AI – Phishing Email Detection System

### Machine Learning-Based Email & URL Threat Detection

---

## 📌 Project Overview

**PhishGuard AI** is a machine learning-based cybersecurity web application designed to identify potentially malicious phishing emails and suspicious URLs.

The system uses Natural Language Processing (NLP), TF-IDF vectorization, and a Scikit-learn classification model to analyze email content and identify phishing indicators.

It also provides static URL inspection, model evaluation metrics, and email analysis history through an interactive security dashboard.

## ✨ Key Features

- **Email Phishing Detection:** Classifies email content as Phishing or Safe using a trained ML model.
- **URL Threat Analysis:** Identifies suspicious URLs, IP-based hosts, URL shorteners, and missing HTTPS.
- **Suspicious Keyword Detection:** Highlights potentially dangerous words and phrases.
- **ML Model Evaluation:** Displays accuracy, precision, recall, F1-score, and confusion matrix.
- **Analysis History:** Stores previous email analysis records using SQLite.
- **Security Dashboard:** Provides an overview of detection statistics and security analysis.
- **Safe Inspection:** Analyzes submitted text and URLs without opening external links.

## 🛠️ Technology Stack

| Component | Technologies |
|---|---|
| Frontend | HTML5, CSS3, JavaScript |
| Backend | Python, Flask |
| Machine Learning | Scikit-learn |
| NLP | TF-IDF Vectorization |
| Data Processing | Pandas, NumPy |
| Database | SQLite |
| Model Storage | Joblib |
| Deployment | GitHub Pages, Render |

## 🧠 Machine Learning Approach

The email detection system follows these steps:

1. **Dataset Preprocessing** – Cleans email text, handles missing values, and removes duplicate records.
2. **Text Vectorization** – Converts email text into numerical features using TF-IDF.
3. **Model Training** – Trains a Logistic Regression classifier using the processed dataset.
4. **Model Evaluation** – Evaluates the trained model using a held-out test dataset.
5. **Email Prediction** – Classifies submitted emails and returns prediction and confidence information.

## 🏗️ Application Architecture

```text
                 USER
                   |
                   v
          GitHub Pages Frontend
             HTML / CSS / JS
                   |
                   v
             Flask REST API
                (Render)
                   |
          +--------+--------+
          |                 |
          v                 v
     Email Analyzer     URL Analyzer
          |                 |
          v                 v
      TF-IDF + ML       URL Heuristics
      Classifier
          |
          v
     Prediction Result
          |
          v
      SQLite Database
          |
          v
     Security Dashboard
```

## 🚀 Application Modules

### 1. Threat Operations Dashboard
Displays email detection statistics, phishing and safe email counts, and recent analysis history.

### 2. Email Threat Scanner
Analyzes email subjects, sender addresses, message content, suspicious keywords, and embedded URLs.

### 3. Static URL Threat Analyzer
Checks URLs for suspicious structures, IP-based hosts, URL shorteners, missing HTTPS, and potential domain impersonation.

### 4. ML Model Performance
Displays model evaluation metrics, classification reports, and confusion matrix results.

### 5. Email Analysis History
Provides access to previously analyzed emails stored in the SQLite database.

## 💻 Backend API

The Flask backend is deployed using Render.

**Backend URL:**

https://phishing-email-detector-2itj.onrender.com

## 📂 Project Structure

```text
phishing-email-detector/
│
├── index.html
├── README.md
│
└── pushgaurd/
    ├── app.py
    ├── analyzer.py
    ├── train_model.py
    ├── requirements.txt
    │
    ├── dataset/
    ├── model/
    ├── database/
    │
    ├── static/
    │   ├── css/
    │   ├── js/
    │   └── images/
    │
    └── templates/
```

## 🎯 Project Objectives

- Develop a machine learning-based phishing email detection system.
- Apply NLP techniques to email classification.
- Identify suspicious URLs and phishing indicators.
- Build an interactive cybersecurity dashboard.
- Demonstrate practical applications of machine learning in cybersecurity.

## ⚠️ Disclaimer

PhishGuard AI is an educational cybersecurity project. Its predictions are automated assessments and should not be treated as a guarantee that an email or URL is safe or malicious. Always verify suspicious messages independently.

---

**Developed as a College Cybersecurity Internship Project.**

---

## 🌐 Live Application

### 🚀 [Click Here to Open PhishGuard AI – Live Website](https://stackdefender.github.io/phishing-email-detector/)


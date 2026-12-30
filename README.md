# AI-Based Phishing Email Detection System
## Demo

https://github.com/user-attachments/assets/ec6b27a3-b311-406c-b6fd-e062e5efd4f8

A full-stack starter for email, URL, and attachment triage. The backend is FastAPI with SQLite scan history; the frontend is React + Vite.

## Run locally

### Backend

```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload
```

API docs: http://localhost:8000/docs

### Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open the Vite URL (normally http://localhost:5173). Set `VITE_API_URL` if the API is hosted elsewhere.

## Detection notes

Email scoring uses a small, explainable TF-IDF + logistic regression pipeline when a model has been trained; otherwise it uses a transparent heuristic scorer. To enable model training, install the optional scientific packages with `pip install -r requirements-ml.txt` from `backend`, then run `python -m app.train_model` with `PHISHING_DATASET` set to a labeled CSV path. URL checks are static lexical/structural signals and never visit the submitted URL. File checks inspect size, extension, magic bytes and SHA-256; they do not execute, unpack, or claim to antivirus-scan content.

This is an educational triage prototype, not a production security boundary. It has no user authentication, external threat-intelligence feed, malware sandbox, or enterprise-grade file scanning. Keep it on localhost unless you add authentication, rate limiting, secure deployment settings, and stronger scanning services.

import json
from fastapi import Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import desc, func
from sqlalchemy.orm import Session
from .database import Base, engine, get_db
from .detectors import analyze_email, analyze_file, analyze_url
from .models import Scan
from .schemas import EmailRequest, UrlRequest

Base.metadata.create_all(bind=engine)
app = FastAPI(title="PhishGuard API", version="1.0.0", description="Educational email, URL, and attachment triage API")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:4173", "http://127.0.0.1:4173"], allow_credentials=False, allow_methods=["GET", "POST"], allow_headers=["*"])

def save_scan(db: Session, kind: str, result: dict):
    row = Scan(kind=kind, verdict=result["verdict"], risk_score=result["risk_score"], summary=result["summary"], indicators=json.dumps(result["indicators"]))
    db.add(row); db.commit(); db.refresh(row)
    return present(row)

def present(row: Scan):
    return {"id": row.id, "kind": row.kind, "verdict": row.verdict, "risk_score": row.risk_score, "summary": row.summary, "indicators": json.loads(row.indicators or "[]"), "created_at": row.created_at}

@app.get("/api/health")
def health(): return {"status": "ok", "service": "PhishGuard API"}

@app.post("/api/scan/email")
def scan_email(payload: EmailRequest, db: Session = Depends(get_db)):
    result = analyze_email(payload.subject, payload.sender, payload.body)
    return save_scan(db, "email", result)

@app.post("/api/scan/url")
def scan_url(payload: UrlRequest, db: Session = Depends(get_db)):
    return save_scan(db, "url", analyze_url(payload.url))

@app.post("/api/scan/file")
async def scan_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    content = await file.read(20 * 1024 * 1024 + 1)
    if len(content) > 20 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds the 20 MiB upload limit")
    return save_scan(db, "file", analyze_file(file.filename or "unnamed", content))

@app.get("/api/history")
def history(limit: int = 20, offset: int = 0, db: Session = Depends(get_db)):
    limit = max(1, min(limit, 100)); offset = max(0, offset)
    total = db.query(func.count(Scan.id)).scalar() or 0
    rows = db.query(Scan).order_by(desc(Scan.created_at), desc(Scan.id)).offset(offset).limit(limit).all()
    return {"items": [present(row) for row in rows], "total": total}

@app.get("/api/stats")
def stats(db: Session = Depends(get_db)):
    total = db.query(func.count(Scan.id)).scalar() or 0
    threats = db.query(func.count(Scan.id)).filter(Scan.verdict == "phishing").scalar() or 0
    return {"total_scans": total, "phishing_detected": threats, "safe_scans": total - threats}

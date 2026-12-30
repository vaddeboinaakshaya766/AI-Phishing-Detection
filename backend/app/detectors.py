"""Local, explainable triage checks. These checks do not fetch URLs or execute files."""
import hashlib
import ipaddress
import os
import re
from email.utils import parseaddr
from urllib.parse import urlsplit

MODEL_PATH = os.path.join(os.path.dirname(__file__), "email_model.joblib")

def _verdict(score: int) -> str:
    return "phishing" if score >= 65 else "suspicious" if score >= 35 else "safe"

def analyze_email(subject: str, sender: str, body: str):
    text = f"{subject}\n{sender}\n{body}"
    indicators, score = [], 5
    checks = [
        (r"\b(urgent|immediately|suspended|unusual activity|final warning)\b", 18, "Urgent or threatening language"),
        (r"\b(verify|confirm|restore|unlock|validate)\b.{0,45}\b(account|password|identity|payment)\b", 22, "Requests account or payment verification"),
        (r"\b(password|one[- ]time code|security code|credit card|bank details)\b", 20, "Requests sensitive information"),
        (r"\b(gift card|wire transfer|crypto|cryptocurrency)\b", 15, "Unusual payment method mentioned"),
        (r"https?://", 8, "Contains a link"),
    ]
    for pattern, points, label in checks:
        if re.search(pattern, text, re.I):
            indicators.append(label); score += points
    addr = parseaddr(sender)[1]
    if sender and (not addr or "@" not in addr):
        indicators.append("Sender address could not be parsed"); score += 10
    if re.search(r"\b(dear customer|dear user|valued customer)\b", body, re.I):
        indicators.append("Generic greeting"); score += 8
    score = min(score, 100)
    model_used = False
    try:
        import joblib
        if os.path.exists(MODEL_PATH):
            model = joblib.load(MODEL_PATH)
            prediction = str(model.predict([text])[0]).lower()
            probability = float(model.predict_proba([text])[0][list(model.classes_).index("phishing")])
            if prediction in {"phishing", "legitimate"}:
                score = round(probability * 100)
                model_used = True
                if prediction == "phishing" and not indicators:
                    indicators.append("Machine learning model identified phishing-like language")
    except Exception:
        pass
    return {"risk_score": score, "verdict": _verdict(score), "summary": "ML model and rule signals" if model_used else "Explainable rule-based email triage", "indicators": indicators or ["No strong phishing indicators found"]}

def analyze_url(raw_url: str):
    value = raw_url.strip()
    candidate = value if "://" in value else "https://" + value
    parsed = urlsplit(candidate)
    host = (parsed.hostname or "").lower()
    score, indicators = 5, []
    if not host:
        return {"risk_score": 90, "verdict": "phishing", "summary": "Malformed URL structure", "indicators": ["Hostname is missing or invalid"]}
    try:
        ipaddress.ip_address(host); indicators.append("Uses an IP address instead of a domain"); score += 30
    except ValueError:
        pass
    if parsed.scheme != "https": indicators.append("Does not use HTTPS"); score += 15
    if host.count(".") >= 4: indicators.append("Unusually deep subdomain structure"); score += 12
    if "@" in parsed.netloc: indicators.append("Contains @ symbol in authority section"); score += 22
    if len(value) > 100: indicators.append("Unusually long URL"); score += 10
    if host.startswith("xn--") or ".xn--" in host: indicators.append("Internationalized/punycode hostname"); score += 20
    if re.search(r"(login|verify|secure|account|update|wallet|password)", parsed.path + "?" + parsed.query, re.I):
        indicators.append("Sensitive-action words in path or query"); score += 12
    if host.count("-") >= 3: indicators.append("Many hyphens in hostname"); score += 8
    score = min(score, 100)
    return {"risk_score": score, "verdict": _verdict(score), "summary": "Static URL structure analysis; URL was not visited", "indicators": indicators or ["No strong structural indicators found"]}

def analyze_file(filename: str, content: bytes):
    safe_name = os.path.basename(filename or "unnamed")
    ext = os.path.splitext(safe_name)[1].lower()
    digest = hashlib.sha256(content).hexdigest()
    score, indicators = 5, [f"SHA-256: {digest}", f"Size: {len(content):,} bytes"]
    risky = {".exe", ".dll", ".scr", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".jar", ".iso", ".lnk"}
    if ext in risky: indicators.append(f"Executable or script file type: {ext}"); score += 45
    if ext in {".docm", ".xlsm", ".pptm"}: indicators.append("Office document can contain macros"); score += 28
    if len(content) == 0: indicators.append("File is empty"); score += 10
    if len(content) > 20 * 1024 * 1024: indicators.append("File exceeds 20 MiB inspection limit"); score += 15
    signatures = [(b"MZ", "Windows PE executable signature", 45), (b"\x7fELF", "Linux executable signature", 45), (b"%PDF", "PDF document signature", 8), (b"PK\x03\x04", "ZIP-based file signature", 5)]
    for magic, label, points in signatures:
        if content.startswith(magic):
            indicators.append(label); score += points
            if label.endswith("executable signature"): break
    if content.startswith(b"MZ") and ext not in {".exe", ".dll", ".scr"}:
        indicators.append("File extension does not match executable signature"); score += 20
    score = min(score, 100)
    return {"risk_score": score, "verdict": _verdict(score), "summary": "Metadata and signature checks only; content was not executed or antivirus-scanned", "indicators": indicators}

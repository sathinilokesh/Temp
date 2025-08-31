from fastapi import FastAPI, UploadFile, File
from fastapi.responses import JSONResponse
from pathlib import Path
import tempfile
import joblib
import pandas as pd
import yaml

from static_extractor import extract
from feature_builder import build_row
from report import write_pdf_report

app = FastAPI(title="APK Fraud Detector API")

MODEL_DIR = Path('data/outputs/models')
REPORTS_DIR = Path('data/outputs/reports')
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

with open('config.yaml','r') as f:
    CFG = yaml.safe_load(f)

MODEL = joblib.load(MODEL_DIR / 'model_xgb.joblib')
FEAT_COLS = joblib.load(MODEL_DIR / 'feature_cols.joblib')


def verdict_from_score(score: float, row: dict) -> str:
    if row.get("vt_over_threshold", 0) == 1:
        return "malicious"

    th_mal = CFG['thresholds']['malicious_score']
    th_rev = CFG['thresholds']['review_low']
    if score >= th_mal:
        return 'malicious'
    if score >= th_rev:
        return 'review'
    return 'benign'


@app.post('/scan')
async def scan(file: UploadFile = File(...)):
    suffix = file.filename.split('.')[-1].lower()
    if suffix != 'apk':
        return JSONResponse({"error": "Please upload an .apk file"}, status_code=400)

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / file.filename
        p.write_bytes(await file.read())
        j = extract(p)
        row = build_row(j, CFG)
        df = pd.DataFrame([row]).reindex(columns=FEAT_COLS, fill_value=0)
        score = float(MODEL.predict_proba(df)[:,1][0])
        v = verdict_from_score(score, row)

        pdf_path = REPORTS_DIR / f"{Path(file.filename).stem}.pdf"
        write_pdf_report(pdf_path, j, score, v)

    return {
        "package": j.get('package'),
        "score": round(score, 3),
        "verdict": v,
        "report_path": str(pdf_path),
        "virustotal": {
            "enabled": bool(row.get("vt_enabled", 0)),
            "malicious": row.get("vt_malicious", 0),
            "suspicious": row.get("vt_suspicious", 0),
            "undetected": row.get("vt_undetected", 0),
            "harmless": row.get("vt_harmless", 0),
            "over_threshold": bool(row.get("vt_over_threshold", 0)),
        },
        "indicators": {
            "dangerous_perms": [p for p in (j.get('permissions') or []) if any(k in p for k in ['SEND_SMS','READ_SMS','SYSTEM_ALERT_WINDOW','REQUEST_INSTALL_PACKAGES'])],
            "exported": j.get('exported'),
            "issuer_cn": j.get('issuer_cn'),
            "icon_phash": j.get('icon_phash'),
            "unique_domain_count": j.get('domain_stats',{}).get('unique_domain_count',0)
        }
    }

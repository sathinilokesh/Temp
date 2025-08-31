# Fake Banking APK Detector — Code Bundle

This repository-style bundle includes runnable code for each part of the architecture:

**Structure**
```
apk-fraud-detector/
├─ README.md
├─ requirements.txt
├─ config.yaml
├─ data/
│  ├─ input_apks/            # put APKs here
│  ├─ store_whitelist.csv    # known-good bank package names & certs (optional)
│  ├─ known_bad_hashes.txt   # SHA256 hashes (optional)
│  └─ outputs/
│     ├─ extracts/           # JSON from static extractor
│     ├─ features.csv        # model features
│     ├─ reports/            # generated PDF reports
│     └─ models/             # trained models
└─ src/
   ├─ utils/
   │  ├─ io.py
   │  ├─ hashing.py
   │  └─ certs.py
   ├─ collector.py
   ├─ precheck.py
   ├─ static_extractor.py
   ├─ feature_builder.py
   ├─ train_model.py
   ├─ classify.py
   ├─ report.py
   ├─ api.py                 # FastAPI inference + report
   └─ dynamic_stub.py        # optional: outline for dynamic analysis hooks
```

---

## README.md
```markdown
# Fake Banking APK Detector

End-to-end pipeline to collect APKs, extract static features (permissions, manifest, cert, icon pHash, strings, URLs), train a classifier, and serve an API to flag suspicious banking impostors. Dynamic analysis is provided as a stub you can extend.

## Quickstart

1. **Install dependencies**
```bash
python -m venv .venv && source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

2. **Prepare data folders**
```
mkdir -p data/input_apks data/outputs/extracts data/outputs/reports data/outputs/models
```
Copy some APKs into `data/input_apks`.

3. **(Optional) Seed whitelists/blacklists**
- Add known-good bank apps to `data/store_whitelist.csv` with columns: `package,issuer_cn,cert_sha256`
- Add known-bad SHA256 hashes to `data/known_bad_hashes.txt`

4. **Run pipeline**
```bash
# A) Precheck (hash/whitelist triage)
python src/precheck.py --apk-dir data/input_apks

# B) Static extraction → JSON
python src/static_extractor.py --apk-dir data/input_apks --out-dir data/outputs/extracts

# C) Build features CSV
python src/feature_builder.py --extracts-dir data/outputs/extracts --out-csv data/outputs/features.csv

# D) Train model (writes model + label encoder)
python src/train_model.py --features data/outputs/features.csv --out-dir data/outputs/models

# E) Classify APKs (CLI) + generate PDF reports
python src/classify.py --apk-dir data/input_apks --model-dir data/outputs/models --out-dir data/outputs
```

5. **Serve API**
```bash
uvicorn src.api:app --reload --port 8080
```
Endpoint: `POST /scan` (multipart file). Returns JSON verdict + reasons; also writes a PDF report.

## Configuration
Edit `config.yaml` to tweak thresholds and feature selection.

## Notes
- Static analysis uses `androguard` for manifest, certs, strings; `Pillow` + `imagehash` for icon pHash; `tldextract` + regex for URL harvesting.
- Dynamic analysis is provided as an extendable stub (`src/dynamic_stub.py`) outlining ADB/Frida/mitmproxy hooks.
- This project avoids external paid APIs by default.

## Safety & Ethics
Use only for research or internal scanning of user-submitted APKs. Respect store/developer policies and local laws.
```

---

## requirements.txt
```txt
androguard==3.3.5
apkutils2==1.0.0
Pillow==10.4.0
imagehash==4.3.1
tldextract==5.1.2
regex==2024.5.15
pandas==2.2.2
numpy==1.26.4
scikit-learn==1.4.2
xgboost==2.0.3
fastapi==0.112.0
uvicorn==0.30.1
python-multipart==0.0.9
reportlab==4.2.0
pyyaml==6.0.1
```

---

## config.yaml
```yaml
thresholds:
  malicious_score: 0.70   # >= -> malicious
  review_low: 0.40        # <0.70 and >=0.40 -> review; else benign
features:
  top_n_strings: 300
  max_url_count: 100
  use_shap: false
report:
  include_strings: false
  include_urls: true
```

---

## src/utils/io.py
```python
import json
from pathlib import Path
from typing import Any, Dict


def read_text(path: Path) -> str:
    return Path(path).read_text(encoding="utf-8", errors="ignore")


def write_json(obj: Dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2))


def read_json(path: Path) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8", errors="ignore"))
```

---

## src/utils/hashing.py
```python
import hashlib
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()
```

---

## src/utils/certs.py
```python
from typing import Optional, Tuple
from androguard.core.bytecodes.apk import APK
import binascii


def get_cert_sha256_and_cn(apk: APK) -> Tuple[Optional[str], Optional[str]]:
    """Return (SHA256 fingerprint, issuer CN) if certificate is present."""
    try:
        certs = apk.get_certificates()
        if not certs:
            return None, None
        cert = certs[0]
        # SHA256 fingerprint
        sha256 = binascii.hexlify(cert.sha256_fingerprint).decode().lower()
        # Issuer CN
        issuer = cert.issuer.human_friendly  # e.g., 'CN=Example, O=Dev'
        cn = None
        if issuer:
            for part in issuer.split(','):
                part = part.strip()
                if part.startswith('CN='):
                    cn = part[3:]
                    break
        return sha256, cn
    except Exception:
        return None, None
```

---

## src/collector.py
```python
import argparse
from pathlib import Path
from utils.hashing import sha256_file


def main(apk_dir: Path):
    apk_paths = list(Path(apk_dir).glob('**/*.apk'))
    print(f"Found {len(apk_paths)} APKs.")
    for p in apk_paths:
        print(f"{p} :: sha256={sha256_file(p)}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk-dir", required=True)
    args = ap.parse_args()
    main(Path(args.apk_dir))
```

---

## src/precheck.py
```python
import argparse
from pathlib import Path
from utils.hashing import sha256_file


def load_set(path: Path):
    if not path.exists():
        return set()
    return set([x.strip().lower() for x in path.read_text().splitlines() if x.strip()])


def main(apk_dir: Path):
    known_bad = load_set(Path('data/known_bad_hashes.txt'))
    print(f"Known-bad hashes loaded: {len(known_bad)}")
    for apk in Path(apk_dir).glob('**/*.apk'):
        h = sha256_file(apk)
        if h in known_bad:
            print(f"[BLOCK] {apk} matches known-bad hash {h}")
        else:
            print(f"[OK] {apk}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk-dir", required=True)
    args = ap.parse_args()
    main(Path(args.apk_dir))
```

---

## src/static_extractor.py
```python
import argparse
import re
from pathlib import Path
from typing import Dict, Any, List

from androguard.core.bytecodes.apk import APK
from PIL import Image
import imagehash
import tldextract

from utils.io import write_json
from utils.hashing import sha256_file
from utils.certs import get_cert_sha256_and_cn

URL_RE = re.compile(r"https?://[\w\-\.\:/%\?=&#]+", re.IGNORECASE)


def extract_icon_phash(apk: APK) -> str | None:
    try:
        icon_path = apk.get_app_icon()
        if not icon_path:
            return None
        data = apk.get_file(icon_path)
        if not data:
            return None
        from io import BytesIO
        im = Image.open(BytesIO(data)).convert('RGB')
        return str(imagehash.phash(im))
    except Exception:
        return None


def harvest_urls(strings: List[str]) -> List[str]:
    urls = []
    for s in strings:
        urls += URL_RE.findall(s)
    # normalize
    cleaned = []
    for u in urls:
        u = u.strip('"\' )')
        cleaned.append(u)
    return list(sorted(set(cleaned)))[:1000]


def domain_stats(urls: List[str]) -> Dict[str, Any]:
    domains = []
    for u in urls:
        ext = tldextract.extract(u)
        if ext.registered_domain:
            domains.append(ext.registered_domain)
    unique = sorted(set(domains))
    return {
        "unique_domains": unique,
        "unique_domain_count": len(unique),
        "total_urls": len(urls),
    }


def extract_strings(apk: APK) -> List[str]:
    # Gather strings from resource table and manifest; androguard decompilation is heavy, keep light
    strings = []
    try:
        for _, _, val in apk.get_android_resources().get_resolved_strings():
            if isinstance(val, str):
                strings.append(val)
    except Exception:
        pass
    try:
        strings.append(apk.get_android_manifest_xml().toxml())
    except Exception:
        pass
    return strings


def extract(apk_path: Path) -> Dict[str, Any]:
    raw_sha256 = sha256_file(apk_path)
    a = APK(apk_path.read_bytes())

    permissions = sorted(set(a.get_permissions()))
    pkg = a.get_package()
    label = a.get_app_name() or ""
    icon_phash = extract_icon_phash(a)
    cert_sha256, issuer_cn = get_cert_sha256_and_cn(a)

    # Components
    activities = a.get_activities() or []
    services = a.get_services() or []
    receivers = a.get_receivers() or []
    providers = a.get_providers() or []

    # Exported flags
    exported = {
        "exported_activities": sum(int(a.get_element('activity', name, 'exported') == 'true') for name in activities),
        "exported_services": sum(int(a.get_element('service', name, 'exported') == 'true') for name in services),
        "exported_receivers": sum(int(a.get_element('receiver', name, 'exported') == 'true') for name in receivers),
    }

    # SDK info
    min_sdk = a.get_min_sdk_version() or ""
    target_sdk = a.get_target_sdk_version() or ""

    # Strings & URLs
    strings = extract_strings(a)
    urls = harvest_urls(strings)
    dstats = domain_stats(urls)

    return {
        "apk_path": str(apk_path),
        "sha256": raw_sha256,
        "package": pkg,
        "label": label,
        "permissions": permissions,
        "activities": activities,
        "services": services,
        "receivers": receivers,
        "providers": providers,
        "exported": exported,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "icon_phash": icon_phash,
        "cert_sha256": cert_sha256,
        "issuer_cn": issuer_cn,
        "urls": urls[:2000],
        "domain_stats": dstats,
    }


def main(apk_dir: Path, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    for apk in Path(apk_dir).glob('**/*.apk'):
        try:
            data = extract(apk)
            out_path = out_dir / f"{apk.stem}.json"
            write_json(data, out_path)
            print(f"[ok] {apk.name} -> {out_path}")
        except Exception as e:
            print(f"[err] {apk.name}: {e}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()
    main(Path(args.apk_dir), Path(args.out_dir))
```

---

## src/feature_builder.py
```python
import argparse
from pathlib import Path
import json
import pandas as pd
from collections import Counter

DANGEROUS = {
    'android.permission.SEND_SMS',
    'android.permission.RECEIVE_SMS',
    'android.permission.READ_SMS',
    'android.permission.WRITE_SMS',
    'android.permission.READ_CONTACTS',
    'android.permission.WRITE_CONTACTS',
    'android.permission.RECORD_AUDIO',
    'android.permission.CALL_PHONE',
    'android.permission.READ_PHONE_STATE',
    'android.permission.SYSTEM_ALERT_WINDOW',
    'android.permission.REQUEST_INSTALL_PACKAGES',
    'android.permission.WRITE_SETTINGS',
}

COMMON_PERMS = list(sorted(DANGEROUS))


def onehot_permissions(perms):
    s = set(perms or [])
    return {f"perm__{p.split('.')[-1].lower()}": int(p in s) for p in COMMON_PERMS}


def exported_counts(exp):
    return {
        'exported_activities': int(exp.get('exported_activities', 0)),
        'exported_services': int(exp.get('exported_services', 0)),
        'exported_receivers': int(exp.get('exported_receivers', 0)),
    }


def build_row(j):
    row = {
        'apk_path': j.get('apk_path'),
        'sha256': j.get('sha256'),
        'package': j.get('package'),
        'label': j.get('label'),
        'min_sdk': int(j.get('min_sdk') or 0),
        'target_sdk': int(j.get('target_sdk') or 0),
        'icon_phash': j.get('icon_phash') or '',
        'cert_sha256': j.get('cert_sha256') or '',
        'issuer_cn': j.get('issuer_cn') or '',
        'url_count': int(j.get('domain_stats', {}).get('total_urls', 0)),
        'unique_domain_count': int(j.get('domain_stats', {}).get('unique_domain_count', 0)),
        'activity_count': len(j.get('activities') or []),
        'service_count': len(j.get('services') or []),
        'receiver_count': len(j.get('receivers') or []),
        'provider_count': len(j.get('providers') or []),
    }
    row.update(exported_counts(j.get('exported', {})))
    row.update(onehot_permissions(j.get('permissions')))

    # Basic heuristic features
    pkg = (j.get('package') or '')
    label = (j.get('label') or '')
    row['pkg_contains_bank'] = int('bank' in pkg.lower() or 'bank' in label.lower())
    row['pkg_len'] = len(pkg)
    row['label_len'] = len(label)

    # URL domain frequency top-5 presence
    urls = j.get('urls') or []
    dom_counts = Counter([u.split('/')[2] if '://' in u else u for u in urls])
    for i, (dom, cnt) in enumerate(dom_counts.most_common(5)):
        row[f'topdom{i+1}_cnt'] = cnt
    for i in range(len(dom_counts.most_common(5)), 5):
        row[f'topdom{i+1}_cnt'] = 0

    return row


def main(extracts_dir: Path, out_csv: Path):
    rows = []
    for jpath in Path(extracts_dir).glob('*.json'):
        j = json.loads(jpath.read_text())
        rows.append(build_row(j))
    df = pd.DataFrame(rows)
    df.to_csv(out_csv, index=False)
    print(f"Wrote {out_csv} with {len(df)} rows and {len(df.columns)} columns.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--extracts-dir", required=True)
    ap.add_argument("--out-csv", required=True)
    args = ap.parse_args()
    main(Path(args.extracts_dir), Path(args.out_csv))
```

---

## src/train_model.py
```python
import argparse
from pathlib import Path
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.preprocessing import OrdinalEncoder
from xgboost import XGBClassifier
import joblib

LABEL_COL = 'label_target'

# For demo, create labels if not provided: treat packages containing "bank" as genuine (0) vs suspicious (1)
# In real use, provide a labeled CSV with a proper column: class in {benign,genuine_bank,malicious}

def build_labels(df: pd.DataFrame) -> pd.Series:
    # Placeholder heuristic labeling — replace with your ground truth
    # 0 = benign/genuine, 1 = malicious
    return (1 - df['pkg_contains_bank']).astype(int)


def select_features(df: pd.DataFrame):
    drop_cols = {'apk_path','sha256','package','issuer_cn','cert_sha256','icon_phash'}
    feat_cols = [c for c in df.columns if c not in drop_cols and not c.startswith('label')]
    return df[feat_cols], feat_cols


def main(features_csv: Path, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(features_csv)

    # Create a placeholder label column if not present
    if 'label_target' not in df.columns:
        df[LABEL_COL] = build_labels(df)

    X, feat_cols = select_features(df)
    y = df[LABEL_COL]

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)

    model = XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.07,
        subsample=0.9,
        colsample_bytree=0.9,
        tree_method='hist',
        random_state=42,
        n_jobs=4
    )
    model.fit(X_train, y_train)

    proba = model.predict_proba(X_test)[:,1]
    preds = (proba >= 0.5).astype(int)
    print(classification_report(y_test, preds))
    try:
        auc = roc_auc_score(y_test, proba)
        print(f"ROC-AUC: {auc:.4f}")
    except Exception:
        pass

    joblib.dump(model, out_dir / 'model_xgb.joblib')
    joblib.dump(feat_cols, out_dir / 'feature_cols.joblib')
    print(f"Saved model + features to {out_dir}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()
    main(Path(args.features), Path(args.out_dir))
```

---

## src/classify.py
```python
import argparse
from pathlib import Path
import json
import pandas as pd
import numpy as np
import joblib

from static_extractor import extract
from feature_builder import build_row
from report import write_pdf_report
import yaml


def load_config():
    with open('config.yaml', 'r') as f:
        return yaml.safe_load(f)


def predict_row(row: dict, model, feat_cols):
    df = pd.DataFrame([row])
    X = df.reindex(columns=feat_cols, fill_value=0)
    proba = float(model.predict_proba(X)[:,1][0])
    return proba


def verdict_from_score(score: float, cfg: dict) -> str:
    th_mal = cfg['thresholds']['malicious_score']
    th_rev = cfg['thresholds']['review_low']
    if score >= th_mal:
        return 'malicious'
    if score >= th_rev:
        return 'review'
    return 'benign'


def main(apk_dir: Path, model_dir: Path, out_dir: Path):
    cfg = load_config()
    model = joblib.load(model_dir / 'model_xgb.joblib')
    feat_cols = joblib.load(model_dir / 'feature_cols.joblib')

    extracts_dir = out_dir / 'extracts'
    reports_dir = out_dir / 'reports'
    extracts_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    for apk in Path(apk_dir).glob('**/*.apk'):
        j = extract(apk)
        row = build_row(j)
        score = predict_row(row, model, feat_cols)
        v = verdict_from_score(score, cfg)
        print(f"{apk.name}: score={score:.3f} -> {v}")
        # Write JSON extract and PDF report
        json_path = extracts_dir / f"{apk.stem}.json"
        Path(json_path).write_text(json.dumps(j, indent=2))
        pdf_path = reports_dir / f"{apk.stem}.pdf"
        write_pdf_report(pdf_path, j, score, v)
        print(f"Report: {pdf_path}")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--apk-dir', required=True)
    ap.add_argument('--model-dir', required=True)
    ap.add_argument('--out-dir', required=True)
    args = ap.parse_args()
    main(Path(args.apk_dir), Path(args.model_dir), Path(args.out_dir))
```

---

## src/report.py
```python
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.units import cm
from reportlab.lib import colors
from pathlib import Path
from typing import Dict, Any


def _line(c, x1, y1, x2, y2):
    c.line(x1, y1, x2, y2)


def write_pdf_report(out_path: Path, j: Dict[str, Any], score: float, verdict: str):
    out_path.parent.mkdir(parents=True, exist_ok=True)
    c = canvas.Canvas(str(out_path), pagesize=A4)
    width, height = A4

    # Header
    c.setFont("Helvetica-Bold", 16)
    c.drawString(2*cm, height-2*cm, "APK Fraud Scan Report")

    c.setFont("Helvetica", 10)
    c.drawString(2*cm, height-3*cm, f"Package: {j.get('package')}")
    c.drawString(2*cm, height-3.5*cm, f"Label: {j.get('label')}")
    c.drawString(2*cm, height-4*cm, f"SHA256: {j.get('sha256')}")

    # Verdict box
    c.setStrokeColor(colors.black)
    c.rect(2*cm, height-6*cm, 12*cm, 2*cm)
    c.setFont("Helvetica-Bold", 12)
    c.drawString(2.3*cm, height-4.7*cm, f"Verdict: {verdict.upper()}  (score={score:.3f})")

    # Key indicators
    y = height-7.5*cm
    c.setFont("Helvetica-Bold", 12)
    c.drawString(2*cm, y, "Indicators")
    y -= 0.5*cm
    c.setFont("Helvetica", 10)
    indicators = [
        f"Permissions: {len(j.get('permissions') or [])}",
        f"Dangerous perms present: {sum(int('SEND_SMS' in p or 'READ_SMS' in p or 'SYSTEM_ALERT_WINDOW' in p or 'REQUEST_INSTALL_PACKAGES' in p) for p in (j.get('permissions') or []))}",
        f"Exported components: act={j.get('exported',{}).get('exported_activities',0)}, svc={j.get('exported',{}).get('exported_services',0)}, rcv={j.get('exported',{}).get('exported_receivers',0)}",
        f"Cert SHA256: {j.get('cert_sha256') or 'n/a'} (Issuer CN: {j.get('issuer_cn') or 'n/a'})",
        f"URLs found: {j.get('domain_stats',{}).get('total_urls',0)} (unique domains: {j.get('domain_stats',{}).get('unique_domain_count',0)})",
        f"Icon pHash: {j.get('icon_phash') or 'n/a'}",
    ]
    for s in indicators:
        c.drawString(2*cm, y, s)
        y -= 0.5*cm

    # URLs (top 10)
    urls = j.get('urls') or []
    if urls:
        y -= 0.5*cm
        c.setFont("Helvetica-Bold", 12)
        c.drawString(2*cm, y, "Sample URLs")
        y -= 0.5*cm
        c.setFont("Helvetica", 9)
        for u in urls[:10]:
            c.drawString(2*cm, y, (u[:95] + '...') if len(u) > 95 else u)
            y -= 0.45*cm
            if y < 2*cm:
                c.showPage(); y = height-2*cm

    c.showPage()
    c.save()
```

---

## src/api.py
```python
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


def verdict_from_score(score: float) -> str:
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
        row = build_row(j)
        df = pd.DataFrame([row]).reindex(columns=FEAT_COLS, fill_value=0)
        score = float(MODEL.predict_proba(df)[:,1][0])
        v = verdict_from_score(score)

        pdf_path = REPORTS_DIR / f"{Path(file.filename).stem}.pdf"
        write_pdf_report(pdf_path, j, score, v)

    return {
        "package": j.get('package'),
        "score": round(score, 3),
        "verdict": v,
        "report_path": str(pdf_path),
        "indicators": {
            "dangerous_perms": [p for p in (j.get('permissions') or []) if any(k in p for k in ['SEND_SMS','READ_SMS','SYSTEM_ALERT_WINDOW','REQUEST_INSTALL_PACKAGES'])],
            "exported": j.get('exported'),
            "issuer_cn": j.get('issuer_cn'),
            "icon_phash": j.get('icon_phash'),
            "unique_domain_count": j.get('domain_stats',{}).get('unique_domain_count',0)
        }
    }
```

---

## src/dynamic_stub.py
```python
"""
This is an extendable stub illustrating how you'd orchestrate dynamic analysis.

Suggested stack:
- Android Emulator or Genymotion device with ADB access
- mitmproxy for outbound traffic capture (set device proxy)
- Frida scripts to hook sensitive APIs (SMS, overlay, Accessibility, Telephony, WebView.postUrl)

This script outlines the control flow and data you would collect.
"""
import argparse
from pathlib import Path
import subprocess
import time


def adb_install(device: str, apk: Path):
    subprocess.check_call(["adb", "-s", device, "install", "-r", str(apk)])


def adb_launch(device: str, package: str):
    # Launch main activity (best-effort)
    subprocess.call(["adb", "-s", device, "shell", "monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"])


def start_mitmproxy_capture(out_pcap: Path):
    # Example: run tcpdump on host (replace with mitmproxy if desired)
    return subprocess.Popen(["tcpdump", "-w", str(out_pcap)])


def main(apk: Path, device: str, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    pcap = out_dir / f"{apk.stem}.pcap"

    # Install and run app
    adb_install(device, apk)
    # Derive package name via aapt/dumpsys if needed; here assume filename contains package
    package = apk.stem

    cap = start_mitmproxy_capture(pcap)
    try:
        adb_launch(device, package)
        time.sleep(30)  # allow behavior
    finally:
        cap.terminate()
        print(f"Saved capture: {pcap}")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--apk', required=True)
    ap.add_argument('--device', default='emulator-5554')
    ap.add_argument('--out-dir', default='data/outputs/dynamic')
    args = ap.parse_args()
    main(Path(args.apk), args.device, Path(args.out_dir))
```

---

# Notes on Extending to Production
- Replace the placeholder labeling in `train_model.py` with your ground-truth labels (`class` column) and adjust the training accordingly.
- For impersonation detection of *specific banks*, maintain a registry of known legitimate package names, certificate fingerprints, and icon pHashes. At inference, compute similarity scores (e.g., Hamming distance on pHash) to flag clones.
- For dynamic analysis, prefer running on a farm of real devices/emulators with scripted user interactions and locale/timezone variations. Capture DNS + TLS SNI, and parse PCAPs into features (domain rarity, JA3/JA4 fingerprints, plaintext creds patterns).
- Add storage (e.g., SQLite/Postgres) to persist scans and reports.
- Wrap everything in Docker for reproducibility if needed.


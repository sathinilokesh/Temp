# 📂 Fake Banking APK Detector — Repository Layout

```
fake_apk_detector/
│
├── collector/
│   └── collect_apks.py        # APK collection script
│
├── precheck/
│   └── precheck.py            # APK hash + VirusTotal lookup
│
├── static_analysis/
│   └── extract_features.py    # Permissions, certs, metadata extraction
│
├── dynamic_analysis/
│   └── sandbox_stub.py        # Placeholder for sandbox/dynamic analysis
│
├── features/
│   └── build_features.py      # Build ML-ready dataset
│
├── model/
│   ├── train_model.py         # ML model training
│   └── classifier.py          # Load model + classify APKs
│
├── reports/
│   └── report_generator.py    # Generate PDF/HTML reports
│
├── api/
│   └── app.py                 # FastAPI service
│
├── utils/
│   ├── apk_utils.py
│   ├── vt_utils.py            # VirusTotal integration
│   └── config.py              # Configuration (API keys etc.)
│
├── requirements.txt
└── README.md
```

---

## 🔹 `utils/vt_utils.py`
```python
import requests
from utils.config import VT_API_KEY

BASE_URL = "https://www.virustotal.com/api/v3/files/"


def check_virustotal(file_hash: str):
    """Query VirusTotal by file hash."""
    headers = {"x-apikey": VT_API_KEY}
    url = BASE_URL + file_hash
    resp = requests.get(url, headers=headers)
    if resp.status_code == 200:
        data = resp.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "undetected": stats.get("undetected", 0),
            "raw": stats
        }
    else:
        return {"error": resp.status_code, "message": resp.text}
```

---

## 🔹 `precheck/precheck.py`
```python
import hashlib
from pathlib import Path
from utils.vt_utils import check_virustotal


def compute_sha256(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


def precheck_apk(file_path: str):
    print(f"[*] Running precheck on {file_path}")
    sha256 = compute_sha256(file_path)
    print(f"[+] SHA256: {sha256}")

    vt_result = check_virustotal(sha256)
    if "error" not in vt_result:
        print(f"[+] VirusTotal Report: {vt_result}")
        if vt_result["malicious"] > 0 or vt_result["suspicious"] > 0:
            print("[!] APK flagged by VirusTotal — HIGH RISK")
    else:
        print(f"[!] VT Error: {vt_result}")

    return sha256, vt_result


if __name__ == "__main__":
    sample = "../samples/sample.apk"
    precheck_apk(sample)
```

---

## 🔹 `utils/config.py`
```python
# Configurations

# ⚠️ Replace with your actual VT API Key
VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"

# Whitelist of genuine bank apps (package name → SHA256 / cert fingerprint)
BANK_WHITELIST = {
    "com.example.realbank": {
        "cert_fingerprint": "AB:CD:EF:..."
    }
}
```

---

## 🔹 Integration Points in Architecture
- **Collector → Precheck**: Each APK collected is hashed and checked against VT.
- **Static Analysis**: If VT already marked APK malicious, we skip deep analysis and mark as high-risk.
- **Model**: VT detection count can be added as a feature for training (hybrid approach).
- **API**: `/scan` endpoint can now also return VirusTotal enrichment data.

---

✅ This extension keeps your ML classifier as the **primary decision maker**, while VT acts as a **threat intelligence enrichment layer**.

Would you like me to also **modify the FastAPI API (`api/app.py`)** so that the `/scan` endpoint automatically includes VirusTotal results in its JSON response?


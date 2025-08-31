# modules/virustotal.py
import requests
import hashlib
import os

API_KEY = os.getenv("VT_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3/files/"

def sha256sum(file_path: str) -> str:
    """Compute SHA256 hash of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def check_virustotal(file_path: str) -> dict:
    """Check an APK on VirusTotal using its hash."""
    file_hash = sha256sum(file_path)
    headers = {"x-apikey": API_KEY}
    resp = requests.get(BASE_URL + file_hash, headers=headers)

    if resp.status_code == 200:
        data = resp.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        return {
            "file_hash": file_hash,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "source": "VirusTotal"
        }
    elif resp.status_code == 404:
        return {
            "file_hash": file_hash,
            "status": "not_found",
            "message": "File not found on VirusTotal"
        }
    else:
        return {
            "file_hash": file_hash,
            "error": resp.status_code,
            "message": resp.text
        }

"""
VirusTotal helper utilities (hash lookup only).
Enable via config.yaml -> virustotal.enabled: true and provide an API key.
If config value starts with "env:", the key is read from that env var.
"""
from __future__ import annotations
import os
from typing import Any, Dict, Optional
import requests

DEFAULT_TIMEOUT = 25


def resolve_api_key(cfg_value: Optional[str]) -> Optional[str]:
    if not cfg_value:
        return os.getenv("VT_API_KEY")
    if isinstance(cfg_value, str) and cfg_value.lower().startswith("env:"):
        return os.getenv(cfg_value.split(":", 1)[1])
    return cfg_value


def lookup_sha256(sha256: str, api_key: Optional[str]) -> Dict[str, Any]:
    """Lookup a file hash on VirusTotal v3 API. Returns a compact dict.
    Never raises; returns an error dict on failure or missing key.
    """
    if not api_key:
        return {"enabled": False, "reason": "no_api_key"}
    headers = {"x-apikey": api_key}
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    try:
        r = requests.get(url, headers=headers, timeout=DEFAULT_TIMEOUT)
        if r.status_code == 200:
            data = r.json()
            attrs = (data.get("data") or {}).get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            return {
                "enabled": True,
                "found": True,
                "link": f"https://www.virustotal.com/gui/file/{sha256}",
                "stats": stats,
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "undetected": int(stats.get("undetected", 0)),
                "harmless": int(stats.get("harmless", 0)),
            }
        if r.status_code == 404:
            return {"enabled": True, "found": False}
        return {"enabled": True, "error": r.status_code, "message": r.text}
    except Exception as e:
        return {"enabled": True, "error": "exception", "message": str(e)}

import argparse
import re
import logging
from pathlib import Path
from typing import Dict, Any, List
import binascii
from io import BytesIO
import os

from androguard.core.apk import APK
from PIL import Image
import imagehash
import tldextract
import yaml

from utils.io import write_json
from utils.hashing import sha256_file
from utils.certs import get_cert_sha256_and_cn
from utils.vt_utils import lookup_sha256, resolve_api_key

# Suppress noisy Androguard DEBUG logs
logging.getLogger("androguard").setLevel(logging.ERROR)

URL_RE = re.compile(r"https?://[\w\-\.\:/%\?=&#]+", re.IGNORECASE)

# -------------------------------
# Config loader (cached)
# -------------------------------
_CFG = None
def load_cfg():
    global _CFG
    if _CFG is None:
        try:
            with open("config.yaml", "r") as f:
                _CFG = yaml.safe_load(f)
        except Exception:
            _CFG = {}
    return _CFG

# -------------------------------
# Helpers
# -------------------------------

def extract_icon_phash(apk: APK) -> str | None:
    """Extract perceptual hash of app icon, with fallback to res/mipmap* or drawable*."""
    try:
        icon_path = apk.get_app_icon()
        data = None
        if icon_path:
            data = apk.get_file(icon_path)

        # fallback: search for any PNG in mipmap/drawable
        if not data:
            for fname in apk.get_files():
                if fname.startswith("res/") and fname.endswith(".png") and (
                    "mipmap" in fname or "drawable" in fname
                ):
                    data = apk.get_file(fname)
                    if data:
                        break

        if not data:
            return None

        im = Image.open(BytesIO(data)).convert("RGB")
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
    # Gather strings from resource table and manifest
    strings = []
    try:
        for _, _, val in apk.get_android_resources().get_resolved_strings().values():
            if isinstance(val, str):
                strings.append(val)
    except Exception:
        pass
    try:
        strings.append(apk.get_android_manifest_xml().toxml())
    except Exception:
        pass
    return strings


def count_exported(manifest, tag: str) -> int:
    """
    Count exported components using Android rules:
    - exported="true" -> exported
    - exported="false" -> not exported
    - missing -> exported if has an intent-filter
    """
    total = 0
    for elem in manifest.findall(f"application/{tag}"):
        exported = elem.get("exported")
        if exported == "true":
            total += 1
        elif exported is None:
            if elem.findall("intent-filter"):
                total += 1
    return total


# -------------------------------
# Core extractor
# -------------------------------

def extract(apk_path: Path) -> Dict[str, Any]:
    cfg = load_cfg()
    vt_cfg = (cfg.get("virustotal") or {})
    vt_enabled = bool(vt_cfg.get("enabled"))
    # api_key = resolve_api_key(vt_cfg.get("api_key")) if vt_enabled else None
    api_key = os.getenv("VT_API_KEY")

    raw_sha256 = sha256_file(apk_path)
    a = APK(str(apk_path))   # ✅ pass path, not bytes

    permissions = sorted(set(a.get_permissions()))
    pkg = a.get_package()
    label = a.get_app_name() or ""
    icon_phash = extract_icon_phash(a)
    cert_sha256, issuer_cn = get_cert_sha256_and_cn(apk_path)

    # Components
    activities = a.get_activities() or []
    services = a.get_services() or []
    receivers = a.get_receivers() or []
    providers = a.get_providers() or []

    # Exported flags
    exported = {"exported_activities": 0, "exported_services": 0, "exported_receivers": 0}
    try:
        manifest = a.get_android_manifest_xml()
        exported = {
            "exported_activities": count_exported(manifest, "activity"),
            "exported_services": count_exported(manifest, "service"),
            "exported_receivers": count_exported(manifest, "receiver"),
        }
    except Exception:
        pass

    # SDK info
    min_sdk = a.get_min_sdk_version() or ""
    target_sdk = a.get_target_sdk_version() or ""

    # Strings & URLs
    strings = extract_strings(a)
    urls = harvest_urls(strings)
    dstats = domain_stats(urls)

    # VirusTotal enrichment
    vt = {"enabled": True}
    if vt_enabled:
        vt = lookup_sha256(raw_sha256, api_key)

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
        "virustotal": vt,
    }


# -------------------------------
# Main
# -------------------------------

def main(apk_dir: Path, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    for apk in Path(apk_dir).glob("**/*.apk"):
        try:
            data = extract(apk)
            out_path = out_dir / f"{apk.stem}.json"
            write_json(data, out_path)
            print(f"[ok] {apk.name} -> {out_path}")
        except Exception as e:
            print(f"[err] {apk.name}: {e}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk-dir", default="data/input_apks", required=True)
    ap.add_argument("--out-dir", default="data/outputs/extracts", required=True)
    args = ap.parse_args()
    main(Path(args.apk_dir), Path(args.out_dir))

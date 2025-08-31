import argparse
from pathlib import Path
import json
import pandas as pd
from collections import Counter
import yaml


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


def load_config():
    """Load global config.yaml."""
    try:
        with open("config.yaml", "r") as f:
            return yaml.safe_load(f)
    except Exception:
        return {}


def onehot_permissions(perms):
    s = set(perms or [])
    return {f"perm__{p.split('.')[-1].lower()}": int(p in s) for p in COMMON_PERMS}


def exported_counts(exp):
    return {
        'exported_activities': int(exp.get('exported_activities', 0)),
        'exported_services': int(exp.get('exported_services', 0)),
        'exported_receivers': int(exp.get('exported_receivers', 0)),
    }


def build_row(j: dict, cfg: dict) -> dict:
    """Convert one static_extractor JSON into a flat feature row dict."""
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

    # === heuristic features ===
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

    # === VirusTotal features ===
    vt = j.get('virustotal') or {}
    stats = vt.get('stats') or {}
    row['vt_enabled'] = int(bool(vt))
    row['vt_malicious'] = int(stats.get('malicious', 0))
    row['vt_suspicious'] = int(stats.get('suspicious', 0))
    row['vt_undetected'] = int(stats.get('undetected', 0))
    row['vt_harmless'] = int(stats.get('harmless', 0))

    th_vt = cfg.get('thresholds', {}).get('vt_malicious_detections', 3)
    row['vt_over_threshold'] = int(row['vt_malicious'] >= th_vt)

    return row


def main(extracts_dir: Path, out_csv: Path, cfg: dict):
    rows = []
    for jpath in Path(extracts_dir).glob('*.json'):
        j = json.loads(jpath.read_text())
        rows.append(build_row(j, cfg))
    df = pd.DataFrame(rows)
    df.to_csv(out_csv, index=False)
    print(f"Wrote {out_csv} with {len(df)} rows and {len(df.columns)} columns.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--extracts-dir", required=True)
    ap.add_argument("--out-csv", required=True)
    args = ap.parse_args()
    cfg = load_config()
    main(Path(args.extracts_dir), Path(args.out_csv), cfg)

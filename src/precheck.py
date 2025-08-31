import argparse
from pathlib import Path
import yaml
from utils.hashing import sha256_file
from utils.vt_utils import lookup_sha256, resolve_api_key


def load_set(path: Path):
    if not path.exists():
        return set()
    return set([x.strip().lower() for x in path.read_text().splitlines() if x.strip()])


def load_cfg():
    try:
        with open('config.yaml', 'r') as f:
            return yaml.safe_load(f)
    except Exception:
        return {}


def main(apk_dir: Path):
    cfg = load_cfg()
    vt_cfg = (cfg.get('virustotal') or {})
    vt_enabled = bool(vt_cfg.get('enabled'))
    vt_key = resolve_api_key(vt_cfg.get('api_key')) if vt_enabled else None

    known_bad = load_set(Path('data/known_bad_hashes.txt'))
    print(f"Known-bad hashes loaded: {len(known_bad)}")

    for apk in Path(apk_dir).glob('**/*.apk'):
        h = sha256_file(apk)
        status = "OK"
        if h in known_bad:
            status = "BLOCK (known bad)"
        vt_info = None
        if vt_enabled:
            vt_info = lookup_sha256(h, vt_key)
            if vt_info.get('found') and vt_info.get('malicious', 0) >= (vt_cfg.get('malicious_engines_threshold') or 3):
                status = "BLOCK (VirusTotal)"
        print(f"[{status}] {apk} sha256={h}")
        if vt_info and vt_info.get('enabled'):
            print(f"  VT: mal={vt_info.get('malicious',0)}, susp={vt_info.get('suspicious',0)}, undet={vt_info.get('undetected',0)}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("apk_dir", type=Path)
    args = ap.parse_args()
    main(args.apk_dir)

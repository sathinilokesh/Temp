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
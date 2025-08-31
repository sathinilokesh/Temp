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


def verdict_from_score(score: float, row: dict, cfg: dict) -> str:
    # VirusTotal override
    if row.get("vt_over_threshold", 0) == 1:
        return "malicious"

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
        row = build_row(j,cfg)
        score = predict_row(row, model, feat_cols)
        v = verdict_from_score(score, row, cfg)
        print(f"{apk.name}: score={score:.3f} -> {v} (VT override={row.get('vt_over_threshold',0)})")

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

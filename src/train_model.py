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
    ap.add_argument("--features", default="data/outputsfeatures.csv", required=True)
    ap.add_argument("--out-dir", default="data/outputs/models", required=True)
    args = ap.parse_args()
    main(Path(args.features), Path(args.out_dir))
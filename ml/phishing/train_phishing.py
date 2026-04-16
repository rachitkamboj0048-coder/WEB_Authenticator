from pathlib import Path
import pickle

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

import sys
import os
# Add root to python path so we can import backend
sys.path.append(str(Path(__file__).resolve().parents[2]))
from backend.utils.feature_extractor import extract_url_features


ROOT = Path(__file__).resolve().parents[2]
DATA_PATH = ROOT / "backend" / "data" / "malicious_phish.csv"
ARTIFACTS = ROOT / "ml" / "artifacts"

FEATURE_COLUMNS = [
    "url_length",
    "special_char_count",
    "has_ip_address",
    "uses_https",
    "subdomain_count",
    "domain_age_days",
]
TARGET_COLUMN = "label"
LABEL_MAP = {"benign": 0, "phishing": 1, "defacement": 2, "malware": 3}


def _build_synthetic_dataset() -> pd.DataFrame:
    data = [
        [23, 5, 0, 1, 0, 2400, 0],
        [75, 18, 1, 0, 3, 55, 1],
        [68, 16, 0, 0, 4, 120, 2],
        [29, 6, 0, 1, 1, 3100, 0],
        [92, 24, 1, 0, 5, 80, 3],
        [33, 7, 0, 1, 0, 1900, 0],
        [61, 14, 0, 0, 2, 220, 1],
        [26, 4, 0, 1, 0, 2600, 0],
        [55, 12, 0, 1, 2, 1400, 2],
        [88, 20, 1, 0, 3, 50, 3],
    ]
    return pd.DataFrame(data, columns=FEATURE_COLUMNS + [TARGET_COLUMN])


def load_data() -> pd.DataFrame:
    if DATA_PATH.exists():
        df = pd.read_csv(DATA_PATH)
        missing = [c for c in ["url", "type"] if c not in df.columns]
        if missing:
            raise ValueError(f"Dataset missing required columns: {missing}")
            
        print(f"Loaded {len(df)} URLs from CSV.")
        
        # Sample to prevent overwhelming memory, using stratify
        sample_size = min(20000, len(df))
        df, _ = train_test_split(df, train_size=sample_size, stratify=df["type"], random_state=42)
        
        print(f"Extracting features for {len(df)} records... This will take a moment.")
        
        features_list = []
        labels = []
        for _, row in df.iterrows():
            features = extract_url_features(row["url"])
            ordered = [
                features["url_length"],
                features["special_char_count"],
                features["has_ip_address"],
                features["uses_https"],
                features["subdomain_count"],
                features["domain_age_days"],
            ]
            features_list.append(ordered)
            cat = str(row["type"]).strip().lower()
            labels.append(LABEL_MAP.get(cat, 0))
            
        final_df = pd.DataFrame(features_list, columns=FEATURE_COLUMNS)
        final_df[TARGET_COLUMN] = labels
        return final_df
        
    return _build_synthetic_dataset()


def main():
    df = load_data().dropna()
    X = df[FEATURE_COLUMNS]
    y = df[TARGET_COLUMN].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    model = RandomForestClassifier(n_estimators=200, random_state=42)
    model.fit(X_train_scaled, y_train)
    preds = model.predict(X_test_scaled)
    print(classification_report(y_test, preds, zero_division=0))

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    with (ARTIFACTS / "phishing_rf.pkl").open("wb") as file:
        pickle.dump(model, file)
    with (ARTIFACTS / "phishing_scaler.pkl").open("wb") as file:
        pickle.dump(scaler, file)

    print("Saved multi-class phishing model artifacts.")


if __name__ == "__main__":
    main()

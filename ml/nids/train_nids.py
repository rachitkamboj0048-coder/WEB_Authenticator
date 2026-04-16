from pathlib import Path
import pickle

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


ROOT = Path(__file__).resolve().parents[2]
DATA_PATH = ROOT / "backend" / "data" / "nsl_kdd_sample.csv"
ARTIFACTS = ROOT / "ml" / "artifacts"

CATEGORICAL = ["protocol_type"]
NUMERIC = ["duration", "packet_count", "byte_count", "error_rate", "connection_count"]
TARGET = "label"

LABEL_MAP = {"normal": 0, "dos": 1, "probe": 2, "r2l": 3, "u2r": 4}


def _build_synthetic_dataset() -> pd.DataFrame:
    rows = [
        ["tcp", 1, 10, 800, 0.01, 2, "normal"],
        ["udp", 2, 220, 24000, 0.22, 25, "dos"],
        ["icmp", 3, 120, 9800, 0.18, 18, "probe"],
        ["tcp", 4, 35, 4000, 0.12, 7, "r2l"],
        ["tcp", 6, 24, 3000, 0.10, 5, "u2r"],
        ["udp", 1, 15, 1200, 0.02, 3, "normal"],
        ["tcp", 3, 210, 22000, 0.30, 20, "dos"],
        ["icmp", 2, 110, 9200, 0.19, 16, "probe"],
        ["tcp", 5, 28, 3500, 0.14, 8, "r2l"],
        ["tcp", 7, 20, 2800, 0.11, 6, "u2r"],
    ]
    cols = CATEGORICAL + NUMERIC + [TARGET]
    return pd.DataFrame(rows, columns=cols)


def load_data() -> pd.DataFrame:
    if DATA_PATH.exists():
        return pd.read_csv(DATA_PATH)
    return _build_synthetic_dataset()


def main():
    df = load_data()
    for col in CATEGORICAL + NUMERIC + [TARGET]:
        if col not in df.columns:
            raise ValueError(f"Missing required NIDS column: {col}")

    df = df[CATEGORICAL + NUMERIC + [TARGET]].copy()
    df[TARGET] = df[TARGET].astype(str).str.lower().map(LABEL_MAP)
    df = df.dropna(subset=[TARGET])

    X = df[CATEGORICAL + NUMERIC]
    y = df[TARGET].astype(int)

    unique_classes = y.nunique()
    test_size = max(0.2, min(0.4, (unique_classes + 1) / len(df)))
    use_stratify = y if int(len(df) * test_size) >= unique_classes else None
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=42, stratify=use_stratify
    )

    numeric_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    categorical_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("onehot", OneHotEncoder(handle_unknown="ignore")),
        ]
    )
    preprocessor = ColumnTransformer(
        transformers=[
            ("num", numeric_pipe, NUMERIC),
            ("cat", categorical_pipe, CATEGORICAL),
        ]
    )

    model = RandomForestClassifier(n_estimators=300, random_state=42)
    pipeline = Pipeline(steps=[("pre", preprocessor), ("clf", model)])

    pipeline.fit(X_train, y_train)
    preds = pipeline.predict(X_test)
    print(classification_report(y_test, preds, zero_division=0))

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    with (ARTIFACTS / "nids_rf.pkl").open("wb") as file:
        pickle.dump(pipeline.named_steps["clf"], file)
    with (ARTIFACTS / "nids_preprocessor.pkl").open("wb") as file:
        pickle.dump(pipeline.named_steps["pre"], file)
    print("Saved NIDS model artifacts.")


if __name__ == "__main__":
    main()

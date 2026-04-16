from pathlib import Path
import pickle


ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS_DIR = ROOT / "ml" / "artifacts"


def _load_pickle(path: Path):
    if not path.exists():
        raise FileNotFoundError(f"Missing model artifact: {path}")
    with path.open("rb") as file:
        return pickle.load(file)


def load_phishing_assets():
    model = _load_pickle(ARTIFACTS_DIR / "phishing_rf.pkl")
    scaler_path = ARTIFACTS_DIR / "phishing_scaler.pkl"
    scaler = _load_pickle(scaler_path) if scaler_path.exists() else None
    return model, scaler


def load_nids_assets():
    model = _load_pickle(ARTIFACTS_DIR / "nids_rf.pkl")
    pre_path = ARTIFACTS_DIR / "nids_preprocessor.pkl"
    preprocessor = _load_pickle(pre_path) if pre_path.exists() else None
    return model, preprocessor

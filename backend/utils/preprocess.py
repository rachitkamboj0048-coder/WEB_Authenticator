import pandas as pd


NIDS_REQUIRED_COLUMNS = [
    "protocol_type",
    "duration",
    "packet_count",
    "byte_count",
    "error_rate",
    "connection_count",
]


def build_nids_feature_vector(records: list[dict]) -> pd.DataFrame:
    frame = pd.DataFrame(records)
    missing = [col for col in NIDS_REQUIRED_COLUMNS if col not in frame.columns]
    if missing:
        raise ValueError(f"Missing NIDS columns: {missing}")

    frame = frame[NIDS_REQUIRED_COLUMNS].copy()
    frame["protocol_type"] = frame["protocol_type"].fillna("tcp").astype(str).str.lower()
    for col in ["duration", "packet_count", "byte_count", "error_rate", "connection_count"]:
        frame[col] = pd.to_numeric(frame[col], errors="coerce").fillna(0.0)
    return frame

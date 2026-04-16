import time
import random
from flask import Blueprint, request
import psutil

from backend.utils.model_loader import load_nids_assets
from backend.utils.preprocess import build_nids_feature_vector
from backend.utils.tshark_capture import capture_with_tshark, is_tshark_available

nids_bp = Blueprint("nids", __name__)
NIDS_LABELS = ["Normal", "DoS", "Probe", "R2L", "U2R"]


def _predict_records(records: list[dict]):
    try:
        model, preprocessor = load_nids_assets()
    except FileNotFoundError as exc:
        return None, ({"error": str(exc)}, 400)

    try:
        frame = build_nids_feature_vector(records)
    except ValueError as exc:
        return None, ({"error": str(exc)}, 400)

    transformed = preprocessor.transform(frame) if preprocessor is not None else frame
    preds = model.predict(transformed)
    probas = model.predict_proba(transformed)

    results = []
    for idx, pred in enumerate(preds):
        class_id = int(pred)
        confidence = float(probas[idx][class_id])
        label = NIDS_LABELS[class_id] if class_id < len(NIDS_LABELS) else str(class_id)
        results.append(
            {
                "record_index": idx,
                "prediction": label,
                "confidence": round(confidence, 4),
                "is_malicious": label != "Normal",
                "alert": "MALICIOUS TRAFFIC" if label != "Normal" else "Normal Traffic",
            }
        )

    return {"results": results}, None


def _capture_live_traffic(duration_seconds: int) -> tuple[list[dict], str]:
    duration_seconds = max(1, min(duration_seconds, 60))
    records = []
    capture_mode = "live_capture"
    try:
        previous = psutil.net_io_counters()
    except (PermissionError, OSError, psutil.Error):
        # Fallback when host/network counters are restricted.
        previous = None
        capture_mode = "simulated_fallback"

    for _ in range(duration_seconds):
        time.sleep(1)
        if previous is None:
            pkt_delta = random.randint(5, 120)
            byte_count = random.randint(500, 20000)
            error_rate = round(random.uniform(0.0, 0.2), 4)
            connection_count = random.randint(1, 40)
            protocol_type = random.choice(["tcp", "udp", "icmp"])
            records.append(
                {
                    "protocol_type": protocol_type,
                    "duration": 1,
                    "packet_count": pkt_delta,
                    "byte_count": byte_count,
                    "error_rate": error_rate,
                    "connection_count": connection_count,
                }
            )
            continue

        current = psutil.net_io_counters()
        sent_delta = max(0, current.bytes_sent - previous.bytes_sent)
        recv_delta = max(0, current.bytes_recv - previous.bytes_recv)
        pkt_delta = max(
            0,
            (current.packets_sent + current.packets_recv)
            - (previous.packets_sent + previous.packets_recv),
        )
        drop_delta = max(
            0,
            (current.dropin + current.dropout) - (previous.dropin + previous.dropout),
        )
        err_delta = max(
            0,
            (current.errin + current.errout) - (previous.errin + previous.errout),
        )

        try:
            connection_count = len(psutil.net_connections(kind="inet"))
        except (PermissionError, OSError, psutil.Error):
            connection_count = 0
        total_packets = max(1, pkt_delta)
        error_rate = min(1.0, (err_delta + drop_delta) / total_packets)

        protocol_type = "tcp"
        if pkt_delta == 0:
            protocol_type = "icmp"
        elif recv_delta > sent_delta * 2:
            protocol_type = "udp"

        records.append(
            {
                "protocol_type": protocol_type,
                "duration": 1,
                "packet_count": pkt_delta,
                "byte_count": sent_delta + recv_delta,
                "error_rate": round(error_rate, 4),
                "connection_count": connection_count,
            }
        )
        previous = current
    return records, capture_mode


@nids_bp.route("/predict-traffic", methods=["POST"])
def predict_traffic():
    payload = request.get_json(silent=True) or {}
    records = payload.get("records")
    if not records or not isinstance(records, list):
        return {"error": "Provide 'records' as a non-empty list."}, 400
    data, error = _predict_records(records)
    if error is not None:
        return error
    return data, 200


@nids_bp.route("/capture-traffic", methods=["POST"])
def capture_and_predict_traffic():
    payload = request.get_json(silent=True) or {}
    duration = int(payload.get("duration_seconds", 10))
    interface = payload.get("interface")
    prefer_tshark = bool(payload.get("prefer_tshark", True))

    records: list[dict] = []
    capture_mode = "live_capture"
    meta: dict = {}

    if prefer_tshark and is_tshark_available():
        try:
            records, meta = capture_with_tshark(duration_seconds=duration, interface=interface)
            capture_mode = "tshark_capture"
        except Exception as exc:
            records, capture_mode = _capture_live_traffic(duration)
            meta = {"tshark_error": str(exc)}
            capture_mode = f"{capture_mode}_after_tshark_fail"
    else:
        records, capture_mode = _capture_live_traffic(duration)
    data, error = _predict_records(records)
    if error is not None:
        return error
    data["capture_duration_seconds"] = max(1, min(duration, 60))
    data["captured_records"] = len(records)
    data["source"] = capture_mode
    if "after_tshark_fail" in capture_mode:
        data["warning"] = "tshark capture failed; used fallback capture method."
        data["tshark"] = meta
    elif capture_mode != "tshark_capture" and capture_mode != "live_capture":
        data["warning"] = "Live OS counters are restricted; used fallback simulated stream."
    elif capture_mode == "tshark_capture":
        data["tshark"] = meta
    return data, 200

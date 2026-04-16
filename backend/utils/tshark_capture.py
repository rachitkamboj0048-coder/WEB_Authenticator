import math
import shutil
import subprocess
from collections import defaultdict


def _guess_default_interface() -> str:
    # macOS common default; can be overridden by request payload.
    return "en0"


def is_tshark_available() -> bool:
    return shutil.which("tshark") is not None


def capture_with_tshark(duration_seconds: int = 10, interface: str | None = None) -> tuple[list[dict], dict]:
    """
    Capture real packets using tshark and aggregate into 1-second windows.

    Output records match the model input schema:
      protocol_type, duration, packet_count, byte_count, error_rate, connection_count
    """
    duration_seconds = max(1, min(int(duration_seconds), 60))
    interface = (interface or _guess_default_interface()).strip()

    if not is_tshark_available():
        raise FileNotFoundError("tshark not found. Install Wireshark/tshark first.")

    # Use tab-separated fields for safe parsing.
    # tcp.analysis.* fields may be empty when not TCP; checksum fields may be empty.
    # frame.time_relative gives capture-relative seconds.
    fields = [
        "frame.time_relative",
        "ip.proto",
        "frame.len",
        "tcp.analysis.retransmission",
        "tcp.analysis.lost_segment",
        "tcp.checksum.status",
        "udp.checksum.status",
        "ip.src",
        "ip.dst",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
    ]

    cmd = [
        "tshark",
        "-i",
        interface,
        "-a",
        f"duration:{duration_seconds}",
        "-l",  # line buffered
        "-n",  # no DNS lookups
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
    ]
    for f in fields:
        cmd.extend(["-e", f])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        meta = {
            "interface": interface,
            "duration_seconds": duration_seconds,
            "tshark_returncode": proc.returncode,
            "stderr": stderr[:2000],
            "cmd": " ".join(cmd),
        }
        raise PermissionError(meta.get("stderr") or "tshark capture failed (permission or interface issue).")

    # Per-second aggregations.
    packets = defaultdict(int)
    bytes_ = defaultdict(int)
    errors = defaultdict(int)
    conns = defaultdict(set)
    proto_packets = defaultdict(lambda: defaultdict(int))  # sec -> proto -> count

    for line in (proc.stdout or "").splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue

        t_rel = parts[0].strip()
        ip_proto = parts[1].strip()
        frame_len = parts[2].strip()

        try:
            t = float(t_rel)
        except ValueError:
            continue
        sec = int(math.floor(t))
        if sec < 0 or sec >= duration_seconds:
            continue

        try:
            flen = int(frame_len)
        except ValueError:
            flen = 0

        # Errors (best-effort). checksum status: 0=good, 1=bad, may be empty.
        err = 0
        for idx in [3, 4]:
            val = parts[idx].strip() if idx < len(parts) else ""
            if val:
                err += 1
        for idx in [5, 6]:
            val = parts[idx].strip() if idx < len(parts) else ""
            if val == "1":
                err += 1

        # Protocol mapping from ip.proto (1=icmp,6=tcp,17=udp)
        proto_type = "tcp"
        if ip_proto == "17":
            proto_type = "udp"
        elif ip_proto == "1":
            proto_type = "icmp"
        elif ip_proto == "6":
            proto_type = "tcp"

        packets[sec] += 1
        bytes_[sec] += max(0, flen)
        errors[sec] += err
        proto_packets[sec][proto_type] += 1

        ip_src = parts[7].strip() if len(parts) > 7 else ""
        ip_dst = parts[8].strip() if len(parts) > 8 else ""
        tcp_sp = parts[9].strip() if len(parts) > 9 else ""
        tcp_dp = parts[10].strip() if len(parts) > 10 else ""
        udp_sp = parts[11].strip() if len(parts) > 11 else ""
        udp_dp = parts[12].strip() if len(parts) > 12 else ""

        sp = tcp_sp or udp_sp or ""
        dp = tcp_dp or udp_dp or ""
        conn_key = (proto_type, ip_src, sp, ip_dst, dp)
        conns[sec].add(conn_key)

    records: list[dict] = []
    for sec in range(duration_seconds):
        pkt = packets[sec]
        by = bytes_[sec]
        err_cnt = errors[sec]
        conn_cnt = len(conns[sec])
        denom = max(1, pkt)
        error_rate = min(1.0, err_cnt / denom)

        # Use dominant protocol in the window.
        dominant = "tcp"
        if proto_packets[sec]:
            dominant = max(proto_packets[sec].items(), key=lambda kv: kv[1])[0]

        records.append(
            {
                "protocol_type": dominant,
                "duration": 1,
                "packet_count": pkt,
                "byte_count": by,
                "error_rate": round(error_rate, 4),
                "connection_count": conn_cnt,
            }
        )

    meta = {
        "interface": interface,
        "duration_seconds": duration_seconds,
        "tshark_returncode": proc.returncode,
    }
    return records, meta


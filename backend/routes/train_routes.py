import subprocess
import sys
from pathlib import Path

from flask import Blueprint

train_bp = Blueprint("train", __name__)


@train_bp.route("/train-models", methods=["POST"])
def train_models():
    root = Path(__file__).resolve().parents[2]
    phishing_script = root / "ml" / "phishing" / "train_phishing.py"
    nids_script = root / "ml" / "nids" / "train_nids.py"

    run_results = {}
    for name, script in [("phishing", phishing_script), ("nids", nids_script)]:
        if not script.exists():
            run_results[name] = {"status": "failed", "error": f"Script not found: {script}"}
            continue
        process = subprocess.run(
            [sys.executable, str(script)],
            capture_output=True,
            text=True,
            cwd=root,
            check=False,
        )
        run_results[name] = {
            "status": "success" if process.returncode == 0 else "failed",
            "stdout": process.stdout[-2000:],
            "stderr": process.stderr[-2000:],
        }

    overall = 200 if all(v.get("status") == "success" for v in run_results.values()) else 500
    return {"training": run_results}, overall

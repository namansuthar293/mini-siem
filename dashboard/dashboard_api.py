# dashboard/dashboard_api.py

from flask import Blueprint, jsonify, request
from pathlib import Path
import sys
import json
from datetime import datetime, timedelta

# Make project root importable (dashboard is parent[0], mini-siem is parent[1])
ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

from config import RULES_DIR, LOGS_DIR, NORMALIZED_LOG_FILE, ALERTS_FILE

# Blueprint
api = Blueprint("api", __name__)


# ------------------------------------------------------
# 1) RULES ENDPOINT
# ------------------------------------------------------
@api.route("/rules")
def rules():
    rules_out = []

    for rule_file in RULES_DIR.glob("*.yml"):
        try:
            content = rule_file.read_text()
            rules_out.append({
                "name": rule_file.name,
                "content": content
            })
        except Exception as e:
            print(f"[ERROR] Cannot read rule: {rule_file} — {e}")

    return jsonify({"rules": rules_out})


# ------------------------------------------------------
# 2) ALERTS TIMESERIES ENDPOINT (for graphs)
# ------------------------------------------------------
@api.route("/alerts_timeseries")
def alerts_timeseries():
    # Query parameters
    hours = int(request.args.get("hours", 24))
    interval_minutes = int(request.args.get("interval_minutes", 60))

    if not ALERTS_FILE.exists():
        return jsonify({"points": []})

    cutoff = datetime.utcnow() - timedelta(hours=hours)
    bucket_size = timedelta(minutes=interval_minutes)

    buckets = {}

    with ALERTS_FILE.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            try:
                alert = json.loads(line)
            except:
                continue

            # Parse timestamp
            ts_raw = alert.get("timestamp", None)
            if not ts_raw:
                continue

            try:
                ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
            except:
                continue

            if ts < cutoff:
                continue

            # Normalized bucket timestamp
            bucket_key = ts.replace(
                minute=(ts.minute // interval_minutes) * interval_minutes,
                second=0,
                microsecond=0
            )

            key = bucket_key.isoformat()
            buckets[key] = buckets.get(key, 0) + 1

    # Convert to list for JSON output
    points = [{"timestamp": k, "count": v} for k, v in sorted(buckets.items())]

    return jsonify({"points": points})

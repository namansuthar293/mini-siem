import sys
import json
import yaml
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Correct project root for src/analytics
ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

from config import NORMALIZED_LOG_FILE, ALERTS_FILE, RULES_DIR


ISO = "%Y-%m-%dT%H:%M:%S.%fZ"


# ---------------- UTILS ---------------- #

def parse_ts(ts):
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except:
        return None


def load_rules():
    rules = []
    for rule_file in RULES_DIR.glob("*.yml"):
        with open(rule_file, "r") as f:
            rule = yaml.safe_load(f)
            if rule.get("type") == "threshold":
                rules.append(rule)
    return rules


def write_alert(alert):
    ALERTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    with ALERTS_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(alert) + "\n")
    print("[ALERT]", alert)


# ---------------- THRESHOLD CORRELATION ---------------- #

def run_threshold_engine():
    """
    Runs all threshold rules once on the entire normalized log file.
    """

    if not NORMALIZED_LOG_FILE.exists():
        print("No logs found.")
        return

    rules = load_rules()
    print(f"[correlator] Loaded {len(rules)} threshold rules")

    # Load all logs into memory once
    logs = []
    with NORMALIZED_LOG_FILE.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            ev = json.loads(line)
            ev_timestamp = parse_ts(ev.get("timestamp"))
            if ev_timestamp:
                ev["parsed_ts"] = ev_timestamp
                logs.append(ev)

    # Evaluate each rule
    for rule in rules:
        field = rule["field"]
        match_value = rule["match"]
        group_by = rule["group_by"]
        threshold = rule["threshold"]
        window = timedelta(seconds=rule["window_seconds"])

        # Windowed event storage
        groups = defaultdict(deque)

        # Process events in chronological order
        logs_sorted = sorted(logs, key=lambda x: x["parsed_ts"])

        for ev in logs_sorted:
            # rule match?
            if str(ev.get(field, "")).upper() != str(match_value).upper():
                continue

            key = ev.get(group_by, None)
            if not key:
                continue

            dq = groups[key]

            # append event time
            dq.append(ev["parsed_ts"])

            # prune old timestamps outside window
            cutoff = ev["parsed_ts"] - window
            while dq and dq[0] < cutoff:
                dq.popleft()

            # threshold reached?
            if len(dq) >= threshold:
                alert = {
                    "id": f"{rule['id']}-{key}-{int(ev['parsed_ts'].timestamp())}",
                    "alert": rule["alert"],
                    "severity": rule.get("severity", "Medium"),
                    "rule_id": rule["id"],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": str(key),
                    "count": len(dq),
                    "rule_type": "threshold"
                }
                write_alert(alert)

                # reset deque to avoid repeated alerts
                dq.clear()

    print("[correlator] Threshold engine completed.")


# Public function for dashboard/analytics_api.py
def run_correlation_once():
    run_threshold_engine()

if __name__ == "__main__":
    print("[correlator] Running correlation manually...")
    run_correlation_once()
    print("[correlator] Done.")

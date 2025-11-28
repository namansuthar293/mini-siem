import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

from config import NORMALIZED_LOG_FILE


def write(entry):
    NORMALIZED_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with NORMALIZED_LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def ts(offset_seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)).isoformat()


def scenario_bruteforce(ip):
    return [
        {"timestamp": ts(1), "src_ip": ip, "event_type": "AUTH_ERROR"},
        {"timestamp": ts(2), "src_ip": ip, "event_type": "AUTH_ERROR"},
        {"timestamp": ts(3), "src_ip": ip, "event_type": "AUTH_ERROR"},
    ]


def scenario_portscan(ip):
    return [
        {"timestamp": ts(10), "src_ip": ip, "event_type": "PORT_SCAN"},
        {"timestamp": ts(11), "src_ip": ip, "event_type": "PORT_SCAN"},
        {"timestamp": ts(12), "src_ip": ip, "event_type": "PORT_SCAN"},
        {"timestamp": ts(13), "src_ip": ip, "event_type": "PORT_SCAN"},
    ]


def scenario_lateral(ip):
    return [
        {"timestamp": ts(20), "src_ip": ip, "event_type": "LOGIN_SUCCESS"},
        {"timestamp": ts(21), "src_ip": ip, "event_type": "FILE_ACCESS"},
    ]


def scenario_config_change(ip):
    return [
        {"timestamp": ts(30), "src_ip": ip, "event_type": "LOGIN_SUCCESS"},
        {"timestamp": ts(31), "src_ip": ip, "event_type": "CONFIG_CHANGE"},
    ]


def scenario_suspicious_login(ip):
    return [
        {"timestamp": ts(40), "src_ip": ip, "event_type": "AUTH_ERROR"},
        {"timestamp": ts(41), "src_ip": ip, "event_type": "AUTH_ERROR"},
        {"timestamp": ts(42), "src_ip": ip, "event_type": "LOGIN_SUCCESS"},
    ]


# Random noise generator
EVENT_TYPES = ["AUTH_ERROR", "FILE_ACCESS", "PORT_SCAN", "LOGIN_SUCCESS", "CONFIG_CHANGE"]
IPS = [f"192.168.1.{i}" for i in range(50, 200)]


def generate_noise_logs(count):
    logs = []
    base = 50
    for i in range(count):
        logs.append({
            "timestamp": ts(base + i),
            "src_ip": random.choice(IPS),
            "event_type": random.choice(EVENT_TYPES),
            "details": {"note": "noise_event"}
        })
    return logs


def generate_all():
    NORMALIZED_LOG_FILE.unlink(missing_ok=True)

    logs = []

    # Trigger all rules multiple times
    logs.extend(scenario_bruteforce("192.168.1.10"))
    logs.extend(scenario_bruteforce("192.168.1.11"))

    logs.extend(scenario_portscan("192.168.1.20"))
    logs.extend(scenario_portscan("192.168.1.21"))

    logs.extend(scenario_lateral("192.168.1.30"))
    logs.extend(scenario_lateral("192.168.1.31"))

    logs.extend(scenario_config_change("192.168.1.40"))
    logs.extend(scenario_config_change("192.168.1.41"))

    logs.extend(scenario_suspicious_login("192.168.1.50"))
    logs.extend(scenario_suspicious_login("192.168.1.51"))

    # Add noise logs to reach 200 total
    needed = 200 - len(logs)
    logs.extend(generate_noise_logs(needed))

    # Write all logs
    for entry in logs:
        write(entry)

    print(f"Generated {len(logs)} logs into {NORMALIZED_LOG_FILE}")


if __name__ == "__main__":
    generate_all()

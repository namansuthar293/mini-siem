# collector.py
"""
Simple JSONL collector: append and read newline-delimited JSON logs.
"""

import os
import json
from typing import List, Optional

DEFAULT_LOG_PATH = os.path.join("logs", "normalized_logs.jsonl")


def ensure_dir_for_file(path: str) -> None:
    d = os.path.dirname(os.path.abspath(path))
    if d and not os.path.exists(d):
        os.makedirs(d, exist_ok=True)


def append_log(log: dict, path: Optional[str] = None) -> None:
    """Append one JSON object to a JSONL file (creates dirs if necessary)."""
    if path is None:
        path = DEFAULT_LOG_PATH
    ensure_dir_for_file(path)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(log, ensure_ascii=False) + "\n")


def read_logs(path: Optional[str] = None, max_lines: Optional[int] = None) -> List[dict]:
    """
    Read newline-delimited JSON file and return list of objects (in file order).
    If the file does not exist, return [].
    """
    if path is None:
        path = DEFAULT_LOG_PATH
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f):
            if max_lines is not None and idx >= max_lines:
                break
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                # skip malformed lines but continue
                continue
    return out


if __name__ == "__main__":
    # quick demo append
    sample = {"timestamp": "2025-01-01T00:00:00Z", "src_ip": "127.0.0.1", "event_type": "DEMO", "details": {"msg": "hello"}}
    append_log(sample)
    print("Wrote sample log to", DEFAULT_LOG_PATH)

# collector.py
"""
Simple JSONL append / read helper used by generator and the API.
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
    if path is None:
        path = DEFAULT_LOG_PATH
    ensure_dir_for_file(path)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(log, ensure_ascii=False) + "\n")

def read_logs(path: Optional[str] = None, max_lines: Optional[int] = None) -> List[dict]:
    if path is None:
        path = DEFAULT_LOG_PATH
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if max_lines is not None and i >= max_lines:
                break
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                # skip malformed lines
                continue
    return out


if __name__ == "__main__":
    # Demo: write a sample
    append_log({"timestamp":"2025-11-27T00:00:00Z","src_ip":"127.0.0.1","event_type":"DEMO","details":{"msg":"hello"}})
    print("Wrote sample to", DEFAULT_LOG_PATH)

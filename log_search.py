# log_search.py
"""
Simple search/filter helpers for normalized logs.

Functions:
- search_logs(query: str = "", severity: str = "", limit: int = 200, path=...) -> list[dict]
- tail_logs(n, path) -> last n logs (most recent)
"""

import os
import json
from typing import List, Optional
from collector import read_logs

DEFAULT_PATH = os.path.join("logs", "normalized_logs.jsonl")


def _severity_for_log(log):
    # if already provided in _severity, use it; else basic heuristic
    if isinstance(log, dict) and "_severity" in log:
        return log["_severity"]
    # lightweight heuristic:
    text = ""
    if isinstance(log, dict):
        for k in ("event_type", "type", "msg", "message", "details"):
            v = log.get(k)
            if isinstance(v, dict):
                text += " " + " ".join(str(x).lower() for x in v.values() if x)
            elif v:
                text += " " + str(v).lower()
    else:
        text = str(log).lower()
    if any(x in text for x in ("fail", "failed", "error", "denied", "refused")):
        return "High"
    if any(x in text for x in ("warn", "warning", "suspicious", "unauthorized", "timeout")):
        return "Medium"
    return "Low"


def search_logs(query: Optional[str] = None, severity: Optional[str] = None, limit: int = 200, path: str = None) -> List[dict]:
    if path is None:
        path = DEFAULT_PATH
    all_logs = read_logs(path)
    q = (query or "").strip().lower()
    out = []
    for log in reversed(all_logs):  # latest-first
        if q:
            # search across JSON text
            if q not in json.dumps(log).lower():
                continue
        if severity:
            sev = _severity_for_log(log)
            if sev.lower() != severity.lower():
                continue
        out.append(log)
        if limit and len(out) >= limit:
            break
    return out


def tail_logs(n: int = 100, path: str = None):
    if path is None:
        path = DEFAULT_PATH
    logs = read_logs(path)
    return logs[-n:]


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--query", default="")
    p.add_argument("--severity", default="")
    p.add_argument("--limit", type=int, default=50)
    args = p.parse_args()
    res = search_logs(query=args.query, severity=args.severity, limit=args.limit)
    print(f"Found {len(res)} logs:")
    for r in res[:50]:
        print(r)

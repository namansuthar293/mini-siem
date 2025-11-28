# analytics_api.py
"""
Analytics API Blueprint for Mini-SIEM dashboard.

Drop this file into your dashboard/ directory and register the blueprint in app.py:
    from analytics_api import analytics_bp
    app.register_blueprint(analytics_bp, url_prefix="/api")

This version includes a robust correlator import that tries multiple module paths,
adjusts sys.path (project-root heuristics), and falls back to loading a local
correlator.py file if present. If no correlator is found, /analyze/run-correlator
returns 404 with a helpful message.
"""

from flask import Blueprint, jsonify, request, current_app
import os
import json
import time
import math
import sys
import importlib
import importlib.util
from datetime import datetime, timezone, timedelta
from collections import Counter, defaultdict

# ----------------------------
# Collector helpers (robust)
# ----------------------------
_append_log = None
_read_logs = None

# Try direct import of collector in current package or project layouts
collector_candidates = [
    "collector",
    "src.collector.collector",
    "src.collector",
    "collector.collector",
    "analytics.collector",
    "dashboard.collector",
]

for cand in collector_candidates:
    try:
        mod = importlib.import_module(cand)
        _append_log = getattr(mod, "append_log", None)
        _read_logs = getattr(mod, "read_logs", None)
        if _append_log or _read_logs:
            break
    except Exception:
        _append_log = _read_logs = None

# ----------------------------
# Robust correlator import
# ----------------------------
_run_correlator = None

def try_import_module(name: str):
    try:
        return importlib.import_module(name)
    except Exception:
        return None

# 1) Try simple/common names first
for name in ("correlator", "src.analytics.correlator", "analytics.correlator", "src.correlator", "dashboard.correlator"):
    mod = try_import_module(name)
    if mod is not None:
        _run_correlator = getattr(mod, "run_correlation_once", None)
        if callable(_run_correlator):
            break
        else:
            _run_correlator = None

# 2) If not found, try to add likely project paths to sys.path and retry
if _run_correlator is None:
    THIS_DIR = os.path.dirname(os.path.abspath(__file__))
    CANDIDATE_DIRS = [
        THIS_DIR,
        os.path.abspath(os.path.join(THIS_DIR, "..")),
        os.path.abspath(os.path.join(THIS_DIR, "..", "..")),
        os.path.abspath(os.path.join(THIS_DIR, "..", "src")),
    ]
    for d in CANDIDATE_DIRS:
        if d and d not in sys.path:
            sys.path.insert(0, d)
    # retry imports
    for name in ("correlator", "src.analytics.correlator", "analytics.correlator", "src.correlator"):
        mod = try_import_module(name)
        if mod is not None:
            _run_correlator = getattr(mod, "run_correlation_once", None)
            if callable(_run_correlator):
                break
            else:
                _run_correlator = None

# 3) File-based fallback: load correlator.py located next to this file (or in parent)
if _run_correlator is None:
    candidate_files = [
        os.path.join(os.path.dirname(__file__), "correlator.py"),
        os.path.join(os.path.dirname(__file__), "..", "correlator.py"),
        os.path.join(os.path.dirname(__file__), "..", "src", "analytics", "correlator.py"),
        os.path.join(os.path.dirname(__file__), "..", "src", "correlator.py"),
    ]
    for cand in candidate_files:
        cand = os.path.abspath(cand)
        if os.path.exists(cand):
            try:
                spec = importlib.util.spec_from_file_location("_local_correlator", cand)
                local_mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(local_mod)  # type: ignore
                _run_correlator = getattr(local_mod, "run_correlation_once", None)
                if callable(_run_correlator):
                    break
                else:
                    _run_correlator = None
            except Exception:
                _run_correlator = None

# Final: _run_correlator is either callable or None
if _run_correlator is None:
    # Helpful debug message in server logs - quiet in production
    try:
        print("[analytics_api] correlator: not found — /analyze/run-correlator will return 404")
    except Exception:
        pass
else:
    try:
        print(f"[analytics_api] correlator loaded: {_run_correlator}")
    except Exception:
        pass

# ----------------------------
# Blueprint & defaults
# ----------------------------
analytics_bp = Blueprint("analytics", __name__)

DEFAULT_JSONL = os.path.join(os.path.dirname(__file__), "logs", "normalized_logs.jsonl")
DEFAULT_JSON = os.path.join(os.path.dirname(__file__), "logs", "normalized_logs.json")  # fallback array
DEFAULT_ALERTS = os.path.join(os.path.dirname(__file__), "logs", "alerts.jsonl")

# ----------------------------
# Helpers
# ----------------------------
def now_iso_z():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def parse_iso_to_dt(ts):
    if ts is None:
        return None
    try:
        if isinstance(ts, (int, float)):
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        s = str(ts)
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s)
    except Exception:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(str(ts), fmt).replace(tzinfo=timezone.utc)
            except Exception:
                continue
    return None

def read_all_logs(jsonl_path=None):
    p = jsonl_path or DEFAULT_JSONL
    # prefer collector.read_logs if available
    if _read_logs:
        try:
            return _read_logs(p)
        except Exception:
            pass
    # fallback to raw JSONL reader
    if not os.path.exists(p):
        # try JSON array fallback
        q = DEFAULT_JSON
        if os.path.exists(q):
            try:
                with open(q, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    return data if isinstance(data, list) else []
            except Exception:
                return []
        return []
    out = []
    with open(p, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                continue
    return out

def append_one_log(obj, jsonl_path=None):
    p = jsonl_path or DEFAULT_JSONL
    if _append_log:
        try:
            _append_log(obj, path=p)
            return True
        except TypeError:
            try:
                _append_log(obj)
                return True
            except Exception:
                pass
        except Exception:
            pass
    # fallback: direct append
    os.makedirs(os.path.dirname(p), exist_ok=True)
    try:
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")
        return True
    except Exception:
        return False

def normalize_log(raw):
    """Return canonical dict with keys: timestamp, src_ip, event_type, details (dict)"""
    if not isinstance(raw, dict):
        return {"timestamp": now_iso_z(), "src_ip": "", "event_type": str(raw), "details": {}, "_raw": raw}
    ts = raw.get("timestamp") or raw.get("time") or raw.get("ts")
    if not ts:
        ts = raw.get("datetime") or raw.get("date") or now_iso_z()
    src = raw.get("src_ip") or raw.get("src") or raw.get("ip") or raw.get("source") or ""
    ev = raw.get("event_type") or raw.get("event") or raw.get("type") or raw.get("action") or ""
    details = raw.get("details") if isinstance(raw.get("details"), dict) else {}
    # promote user/message fields into details
    for k in ("user","username","msg","message","info"):
        if k in raw and k not in details:
            details[k] = raw.get(k)
    out = {"timestamp": ts, "src_ip": src, "event_type": ev, "details": details, "_raw": raw}
    return out

def severity_for_log(l):
    text = ""
    if isinstance(l, dict):
        for k in ("event_type","type","msg","message","details"):
            v = l.get(k)
            if isinstance(v, dict):
                text += " " + " ".join(str(x).lower() for x in v.values() if x)
            elif v:
                text += " " + str(v).lower()
    else:
        text = str(l).lower()
    if any(x in text for x in ("fail","failed","error","denied","refused")):
        return "High"
    if any(x in text for x in ("warn","warning","suspicious","unauthorized","timeout")):
        return "Medium"
    return "Low"

# ---------------- endpoints ----------------

@analytics_bp.route("/analyze/summary", methods=["GET"])
def summary():
    """
    Returns:
      { total_logs, total_alerts (if file exists), event_types: {type:count}, severity_counts, top_sources: [[ip,count],...]}
    """
    logs = read_all_logs()
    alerts_path = DEFAULT_ALERTS
    alerts = []
    if os.path.exists(alerts_path):
        try:
            with open(alerts_path, "r", encoding="utf-8") as f:
                alerts = [json.loads(l) for l in f if l.strip()]
        except Exception:
            alerts = []
    # normalize
    norm = [normalize_log(l) for l in logs]
    total = len(norm)
    evt_counts = Counter([n["event_type"] or "UNKNOWN" for n in norm])
    sev_counts = Counter([severity_for_log(n) for n in norm])
    src_counts = Counter([n["src_ip"] or "unknown" for n in norm])
    top_src = src_counts.most_common(10)
    return jsonify({
        "total_logs": total,
        "total_alerts": len(alerts),
        "event_types": dict(evt_counts),
        "severity_counts": dict(sev_counts),
        "top_sources": top_src
    })


@analytics_bp.route("/analyze/top-sources", methods=["GET"])
def top_sources():
    """
    Query params: n (default 10), since_minutes (optional)
    """
    n = int(request.args.get("n", "10"))
    since_min = request.args.get("since_minutes")
    logs = read_all_logs()
    if since_min:
        try:
            cutoff = datetime.now(timezone.utc) - timedelta(minutes=int(since_min))
            logs = [l for l in logs if parse_iso_to_dt(l.get("timestamp") or l.get("time") or l.get("ts") ) and parse_iso_to_dt(l.get("timestamp") or l.get("time") or l.get("ts")) >= cutoff]
        except Exception:
            pass
    norm = [normalize_log(l) for l in logs]
    src_counts = Counter([n["src_ip"] or "unknown" for n in norm])
    return jsonify({"top_sources": src_counts.most_common(n)})


@analytics_bp.route("/analyze/timeseries", methods=["GET"])
def timeseries():
    """
    params:
      - interval_minutes (default 60)
      - hours (default 24)
      - group_by: one of 'event_type' or 'severity'  (default event_type)
    returns:
      { buckets: [iso labels], series: { key: [counts...] } }
    """
    try:
        interval = int(request.args.get("interval_minutes", "60"))
        hours = int(request.args.get("hours", "24"))
    except Exception:
        interval = 60
        hours = 24
    group_by = request.args.get("group_by", "event_type")
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    # build buckets
    total_minutes = hours * 60
    buckets_count = max(1, total_minutes // interval)
    buckets = [start + timedelta(minutes=i*interval) for i in range(buckets_count+1)]
    labels = [b.isoformat().replace("+00:00","Z") for b in buckets[:-1]]
    series = defaultdict(lambda: [0]*buckets_count)
    logs = read_all_logs()
    for l in logs:
        dt = parse_iso_to_dt(l.get("timestamp") or l.get("time") or l.get("ts"))
        if not dt or dt < start or dt > end:
            continue
        idx = int((dt - start).total_seconds() // (interval*60))
        if idx < 0 or idx >= buckets_count:
            continue
        if group_by == "severity":
            key = severity_for_log(l)
        else:
            key = (l.get("event_type") or l.get("event") or "UNKNOWN")
        series[key][idx] += 1
    return jsonify({"buckets": labels, "series": series})


@analytics_bp.route("/analyze/search", methods=["GET"])
def search_logs():
    """
    Query params:
      q: search string (looks across JSON)
      severity: High/Medium/Low (optional)
      limit, offset
      sort: newest|oldest
    """
    q = (request.args.get("q") or "").strip().lower()
    severity = request.args.get("severity")
    try:
        limit = min(1000, max(1, int(request.args.get("limit", "200"))))
    except Exception:
        limit = 200
    try:
        offset = max(0, int(request.args.get("offset", "0")))
    except Exception:
        offset = 0
    sort = request.args.get("sort", "newest")
    logs = read_all_logs()
    # filter by severity if requested
    def match(log):
        if not isinstance(log, dict):
            return False
        if severity:
            if severity_for_log(log).lower() != severity.lower():
                return False
        if q:
            js = json.dumps(log).lower()
            if q not in js:
                return False
        return True
    filtered = [l for l in logs if match(l)]
    # sort
    def key_dt(l):
        dt = parse_iso_to_dt(l.get("timestamp") or l.get("time") or l.get("ts"))
        return dt.timestamp() if dt else 0
    filtered.sort(key=key_dt, reverse=(sort=="newest"))
    # pagination
    page = filtered[offset: offset+limit]
    # normalize
    page_norm = [normalize_log(l) for l in page]
    # add severity
    for p in page_norm:
        p["_severity"] = severity_for_log(p)
    return jsonify({"total": len(filtered), "count": len(page_norm), "results": page_norm})


@analytics_bp.route("/analyze/ingest", methods=["POST"])
def ingest():
    """
    POST a single JSON object or an array of objects.
    Example:
      POST /api/analyze/ingest
      Body: {"timestamp":"...","ip":"1.2.3.4","event":"LOGIN_FAILED","user":"bob"}
    Response: {written: N, errors: []}
    """
    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"ok": False, "msg": "Invalid JSON body"}), 400
    items = payload if isinstance(payload, list) else [payload]
    written = 0
    errors = []
    for it in items:
        try:
            # normalize simple shapes to canonical storage
            stored = normalize_log(it)
            # Write canonical stored object to JSONL (so later reads don't need normalization)
            if append_one_log(stored):
                written += 1
            else:
                errors.append({"item": it, "error": "append_failed"})
        except Exception as e:
            errors.append({"item": it, "error": str(e)})
    return jsonify({"ok": True, "written": written, "errors": errors}), (200 if not errors else 207)


@analytics_bp.route("/analyze/anomalies", methods=["GET"])
def anomalies():
    """
    Lightweight anomaly detection:
      - counts events per source in 'window_minutes' (default 60)
      - compute mean/std over all sources, flag sources with count > mean + (k * std)
    Query params:
      window_minutes (default 60), k (default 3), min_count (optional)
    Returns: list of {src, count, zscore, flagged}
    """
    try:
        window = int(request.args.get("window_minutes", "60"))
        k = float(request.args.get("k", "3"))
        min_count = int(request.args.get("min_count", "0"))
    except Exception:
        window, k, min_count = 60, 3.0, 0
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=window)
    logs = read_all_logs()
    counts = Counter()
    for l in logs:
        dt = parse_iso_to_dt(l.get("timestamp") or l.get("time") or l.get("ts"))
        if not dt or dt < cutoff:
            continue
        src = l.get("src_ip") or l.get("src") or l.get("ip") or "unknown"
        counts[src] += 1
    values = list(counts.values()) or [0]
    mean = sum(values) / len(values)
    variance = sum((v-mean)**2 for v in values) / len(values)
    std = math.sqrt(variance)
    out = []
    for src, cnt in counts.items():
        z = (cnt - mean) / (std or 1)
        flagged = (cnt >= min_count) and (z >= k)
        out.append({"src": src, "count": cnt, "zscore": z, "flagged": bool(flagged)})
    # sort flagged first
    out.sort(key=lambda x: (-int(x["flagged"]), -x["count"]))
    return jsonify({"window_minutes": window, "mean": mean, "std": std, "results": out})


@analytics_bp.route("/analyze/run-correlator", methods=["POST"])
def run_correlator():
    """
    Trigger the correlator (if available). Useful for on-demand alert generation.
    """
    if _run_correlator is None:
        return jsonify({"ok": False, "msg": "correlator not available"}), 404
    try:
        # run in-process (blocking)
        _run_correlator()
        return jsonify({"ok": True, "msg": "correlator executed"})
    except Exception as e:
        return jsonify({"ok": False, "msg": str(e)}), 500

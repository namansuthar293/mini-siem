# app.py
"""
Flask dashboard backend — improved ingestion & normalization.
Drop into dashboard/ and run: python app.py
"""

import os
import json
import hmac
import sys
from collections import Counter
from datetime import datetime, timezone, timedelta
from flask import Flask, render_template, jsonify, redirect, url_for, session, request, send_from_directory
from analytics_api import analytics_bp
from pathlib import Path

from correlator import run_correlation_once

# Make project root importable
ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

from config import RULES_DIR, LOGS_DIR, NORMALIZED_LOG_FILE, ALERTS_FILE


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_JSONL = os.path.join(BASE_DIR, "logs", "normalized_logs.jsonl")
ALERT_FILE = os.path.join(BASE_DIR, "logs", "alerts.jsonl")
RULES_FILE = os.path.join(BASE_DIR, "rules.yaml")

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = os.environ.get("FLASK_SECRET", "dev-secret-key")

from dashboard_api import api
app.register_blueprint(api, url_prefix="/public/api")


# ---------- utilities ----------
def ensure_file_and_dir(path):
    d = os.path.dirname(path)
    if d and not os.path.exists(d):
        os.makedirs(d, exist_ok=True)
    if not os.path.exists(path):
        open(path, "a", encoding="utf-8").close()


def read_jsonl(path):
    """Return list of objects from JSONL file, or [] if missing/empty."""
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                # ignore malformed line
                continue
    return out


def read_json_array_file(path):
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                return data
    except Exception:
        return []
    return []


def normalize_log(raw: dict) -> dict:
    """
    Normalize various incoming formats to standard:
    { timestamp, src_ip, event_type, details (object) }
    Accepts keys like: ip, src, src_ip; event, event_type; user -> details.user
    """
    if not isinstance(raw, dict):
        return {"timestamp": str(raw), "src_ip": "", "event_type": str(raw), "details": {}}

    out = {}
    # timestamp - prefer 'timestamp', else 'time' or 'ts'
    ts = raw.get("timestamp") or raw.get("time") or raw.get("ts")
    if not ts:
        # try to build from epoch if provided as number
        if isinstance(raw.get("epoch"), (int, float)):
            try:
                out_ts = datetime.fromtimestamp(raw.get("epoch"), tz=timezone.utc).isoformat().replace("+00:00", "Z")
                out["timestamp"] = out_ts
            except Exception:
                out["timestamp"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        else:
            out["timestamp"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    else:
        out["timestamp"] = ts

    # src_ip
    out["src_ip"] = raw.get("src_ip") or raw.get("src") or raw.get("ip") or raw.get("source") or ""

    # event_type
    out["event_type"] = raw.get("event_type") or raw.get("event") or raw.get("type") or raw.get("eventName") or ""

    # details - ensure it's an object; include user if present
    details = raw.get("details") if isinstance(raw.get("details"), dict) else {}
    # promote fields into details if they exist separately
    if "user" in raw and "user" not in details:
        details["user"] = raw.get("user")
    # include any other useful keys not already mapped
    for k in ("msg", "message", "info"):
        if k in raw and k not in details:
            details[k] = raw.get(k)
    out["details"] = details

    # carry through original payload for debugging
    out["_raw"] = raw
    return out


def severity_for_log(log):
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
    if any(x in text for x in ("fail", "failed", "error", "denied", "refused", "forbidden")):
        return "High"
    if any(x in text for x in ("suspicious", "warn", "warning", "unauthorized", "timeout")):
        return "Medium"
    return "Low"


def compute_stats(logs, alerts):
    total_logs = len(logs)
    total_alerts = len(alerts)
    event_types = Counter()
    failed_count = 0
    src_count = Counter()
    for log in logs:
        et = log.get("event_type")
        if et:
            event_types[str(et)] += 1
            if "fail" in str(et).lower():
                failed_count += 1
        src = log.get("src_ip")
        if src:
            src_count[str(src)] += 1
    top_src = src_count.most_common(10)
    return {"total_logs": total_logs, "total_alerts": total_alerts, "failed_count": failed_count, "top_src": top_src, "event_types": dict(event_types)}


# ---------- auth ----------
def check_credentials(username: str, password: str) -> bool:
    expected_user = os.environ.get("MINI_SIEM_USER", "admin")
    expected_pass = os.environ.get("MINI_SIEM_PASS", "adminpass")
    try:
        import hmac as _hmac
        a = username.encode("utf-8")
        b = expected_user.encode("utf-8")
        c = password.encode("utf-8")
        d = expected_pass.encode("utf-8")
        return _hmac.compare_digest(a, b) and _hmac.compare_digest(c, d)
    except Exception:
        return False

def is_logged_in():
    return bool(session.get("logged_in"))


# ---------- routes ----------
@app.route("/")
def root():
    if is_logged_in():
        return redirect(url_for("home"))
    return redirect(url_for("login"))


@app.route("/home")
def home():
    if not is_logged_in():
        return redirect(url_for("login"))

    # ensure files exist
    ensure_file_and_dir(LOG_JSONL)
    ensure_file_and_dir(ALERT_FILE)

    # primary: read JSONL. If empty, fallback to JSON array file.
    raw_logs = read_jsonl(LOG_JSONL)
    if not raw_logs:
        raw_logs = read_json_array_file(LOG_JSONL)

    # normalize logs to canonical shape
    logs = [normalize_log(r) for r in raw_logs]

    # read alerts
    alerts = read_jsonl(ALERT_FILE)

    stats = compute_stats(logs, alerts)
    return render_template("index.html", stats=stats)


@app.route("/login", methods=["GET","POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("home"))
    error = None
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = (request.form.get("password") or "").strip()
        if not username or not password:
            error = "Username and password required"
        elif check_credentials(username, password):
            session.clear()
            session["logged_in"] = True
            session["username"] = username
            return redirect(url_for("home"))
        else:
            error = "Invalid credentials"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# public API: logs (normalized)
@app.route("/public/api/logs")
def public_logs():
    ensure_file_and_dir(LOG_JSONL)
    raw_logs = read_jsonl(LOG_JSONL)
    if not raw_logs:
        raw_logs = read_json_array_file(LOG_JSONL)
    logs = [normalize_log(r) for r in raw_logs]
    out = []
    for l in logs:
        r = dict(l)
        r["_severity"] = severity_for_log(l)
        out.append(r)
    return jsonify(out)


@app.route("/public/api/stats")
def public_stats():
    ensure_file_and_dir(LOG_JSONL)
    raw_logs = read_jsonl(LOG_JSONL)
    if not raw_logs:
        raw_logs = read_json_array_file(LOG_JSONL)
    logs = [normalize_log(r) for r in raw_logs]
    alerts = read_jsonl(ALERT_FILE)
    return jsonify(compute_stats(logs, alerts))


@app.route("/public/api/alerts")
def public_alerts():
    ensure_file_and_dir(ALERT_FILE)
    return jsonify(read_jsonl(ALERT_FILE))


@app.route("/public/api/rules")
def public_rules():
    # simple loader
    if not os.path.exists(RULES_FILE):
        return jsonify([])
    try:
        import yaml
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
            return jsonify(data if data else [])
    except Exception:
        try:
            with open(RULES_FILE, "r", encoding="utf-8") as f:
                return jsonify(json.load(f))
        except Exception:
            return jsonify([])


# Admin endpoints for rules/alerts (require login)
@app.route("/api/rules/validate", methods=["POST"])
def api_rules_validate():
    if not is_logged_in():
        return jsonify({"ok": False, "msg": "Login required"}), 403
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    if not text:
        return jsonify({"ok": False, "msg": "No text"}), 400
    try:
        parsed = json.loads(text)
        return jsonify({"ok": True, "parsed": parsed})
    except Exception:
        try:
            import yaml
            parsed = yaml.safe_load(text)
            return jsonify({"ok": True, "parsed": parsed})
        except Exception as e:
            return jsonify({"ok": False, "msg": str(e)}), 400


@app.route("/api/rules/save", methods=["POST"])
def api_rules_save():
    if not is_logged_in():
        return jsonify({"ok": False, "msg": "Login required"}), 403
    data = request.get_json(silent=True) or {}
    rules = data.get("rules")
    if rules is None:
        return jsonify({"ok": False, "msg": "No rules provided"}), 400
    try:
        try:
            import yaml
            with open(RULES_FILE, "w", encoding="utf-8") as f:
                yaml.safe_dump(rules, f)
        except Exception:
            with open(RULES_FILE, "w", encoding="utf-8") as f:
                json.dump(rules, f, indent=2)
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"ok": False, "msg": str(e)}), 500

@app.route("/rules")
def rules_page():
    """
    Rules admin page. Template uses url_for('rules_page') so function name must be rules_page.
    Requires login (redirects to /login if not).
    Loads rules from RULES_FILE (YAML if PyYAML available, else JSON).
    """
    if not is_logged_in():
        return redirect(url_for("login"))

    rules = []
    if os.path.exists(RULES_FILE):
        try:
            import yaml  # type: ignore
            with open(RULES_FILE, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
                if isinstance(data, list):
                    rules = data
                elif isinstance(data, dict) and "rules" in data and isinstance(data["rules"], list):
                    rules = data["rules"]
                else:
                    # If file is a single rule dict, wrap it
                    if isinstance(data, dict):
                        rules = [data]
        except Exception:
            # fallback to JSON load
            try:
                with open(RULES_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        rules = data
                    elif isinstance(data, dict) and "rules" in data and isinstance(data["rules"], list):
                        rules = data["rules"]
                    else:
                        if isinstance(data, dict):
                            rules = [data]
            except Exception:
                rules = []

    return render_template("rules.html", rules=rules)


@app.route("/api/alerts/clear", methods=["POST"])
def api_alerts_clear():
    if not is_logged_in():
        return jsonify({"ok": False, "msg": "Login required"}), 403
    try:
        if os.path.exists(ALERT_FILE):
            bak = ALERT_FILE + ".bak"
            os.replace(ALERT_FILE, bak)
        open(ALERT_FILE, "w", encoding="utf-8").close()
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"ok": False, "msg": str(e)}), 500


@app.route("/static/<path:filename>")
def static_files(filename):
    return send_from_directory(os.path.join(BASE_DIR, "static"), filename)


if __name__ == "__main__":
    # ensure files exist
    ensure_file_and_dir(LOG_JSONL)
    ensure_file_and_dir(ALERT_FILE)
    app.run(port=5002, debug=True)

app.register_blueprint(analytics_bp, url_prefix="/api")
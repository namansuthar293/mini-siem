# rule_loader.py
"""
Rule loader / validator for Mini-SIEM.

Rules are expected in rules.yaml (list of objects). Example rule:
- id: "login_fail_threshold"
  alert: "Multiple failed logins"
  condition:
    field: event_type
    equals: LOGIN_FAILED
  threshold: 3
  window_seconds: 60
  severity: High

This module exposes:
- load_rules(path) -> list
- validate_rule(rule) -> (True, "") or (False, "error")
- save_rules(path, rules) -> None
"""

import os
import json
from typing import List, Tuple

try:
    import yaml
except Exception:
    yaml = None


def _read_yaml(path: str):
    if yaml is None:
        raise RuntimeError("PyYAML not installed. Install with `pip install pyyaml` to use YAML rules.")
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _write_yaml(path: str, data):
    if yaml is None:
        raise RuntimeError("PyYAML not installed. Install with `pip install pyyaml` to use YAML rules.")
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump(data, f)


def load_rules(path: str = "rules.yaml") -> List[dict]:
    """Load rules from YAML or JSON file. Returns list of rule dicts or []"""
    if not os.path.exists(path):
        return []
    # try YAML then JSON
    if yaml is not None:
        try:
            data = _read_yaml(path)
            if isinstance(data, list):
                return data
            if isinstance(data, dict) and "rules" in data and isinstance(data["rules"], list):
                return data["rules"]
        except Exception:
            pass
    # fallback: try JSON
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                return data
            if isinstance(data, dict) and "rules" in data:
                return data["rules"]
    except Exception:
        pass
    return []


def validate_rule(rule: dict) -> Tuple[bool, str]:
    """Very light validation for a rule; returns (ok, message)."""
    if not isinstance(rule, dict):
        return False, "Rule must be a dict/object"
    if not rule.get("id") and not rule.get("alert"):
        return False, "Rule must have an 'id' or 'alert' field"
    if "condition" not in rule:
        return False, "Rule must include a 'condition' object"
    cond = rule["condition"]
    if not isinstance(cond, dict):
        return False, "condition must be an object"
    if "field" not in cond:
        return False, "condition must have 'field'"
    # At least one match operator expected: equals/contains/regex
    if not any(op in cond for op in ("equals", "contains", "regex")):
        return False, "condition must specify 'equals', 'contains', or 'regex'"
    # threshold/window optional but if provided must be int
    if "threshold" in rule and not isinstance(rule["threshold"], int):
        return False, "threshold must be an integer"
    if "window_seconds" in rule and not isinstance(rule["window_seconds"], int):
        return False, "window_seconds must be an integer"
    if "severity" in rule and rule["severity"] not in ("Low", "Medium", "High"):
        return False, "severity must be one of Low, Medium, High"
    return True, ""


def save_rules(path: str, rules: List[dict]) -> None:
    """Save rules to path (YAML if PyYAML available, else JSON)."""
    if yaml is not None:
        _write_yaml(path, rules)
    else:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rules, f, indent=2)


if __name__ == "__main__":
    # quick CLI: load & print validation
    import sys
    p = sys.argv[1] if len(sys.argv) > 1 else "rules.yaml"
    rules = load_rules(p)
    print(f"Loaded {len(rules)} rules from {p}")
    for r in rules:
        ok, msg = validate_rule(r)
        print(f"- {r.get('id') or r.get('alert')}: {'OK' if ok else 'ERROR: ' + msg}")

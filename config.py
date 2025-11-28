# config.py
from pathlib import Path

# Project root (folder where THIS file lives)
PROJECT_ROOT = Path(__file__).resolve().parent

# Dashboard directories
DASHBOARD_DIR = PROJECT_ROOT / "dashboard"
LOGS_DIR = DASHBOARD_DIR / "logs"
RULES_DIR = DASHBOARD_DIR / "rules"

# Log files used across the SIEM
NORMALIZED_LOG_FILE = LOGS_DIR / "normalized_logs.jsonl"
ALERTS_FILE = LOGS_DIR / "alerts.jsonl"

# Make sure directories exist
LOGS_DIR.mkdir(parents=True, exist_ok=True)
RULES_DIR.mkdir(parents=True, exist_ok=True)

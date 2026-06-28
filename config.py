import os
import sys
import json
from pathlib import Path

BASE_DIR = Path(getattr(sys, '_MEIPASS', Path(__file__).parent))

CONFIG = {
    "app_name": "WebSecure Auditor",
    "version": "2.0.0",
    "host": "0.0.0.0",
    "port": 8443,
    "debug": False,
    "secret_key": os.urandom(32).hex(),
    "max_threads": 20,
    "request_timeout": 15,
    "user_agent": "WebSecureAuditor/2.0 Security Scanner",
    "max_redirects": 5,
    "verify_ssl": True,
    "rate_limit": 0.1,
    "reports_dir": str(BASE_DIR / "reports"),
    "plugins_enabled": [],
    "plugins_disabled": [],
    "proxy": None,
    "auth": None,
}

def load_config(path=None):
    cfg = dict(CONFIG)
    if path and Path(path).exists():
        with open(path) as f:
            cfg.update(json.load(f))
    return cfg

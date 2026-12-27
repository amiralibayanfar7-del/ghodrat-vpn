"""Paths and constants for Ghodrat VPN."""
import os
import sys
from pathlib import Path

ROOT = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent


def _data_dir() -> Path:
    base = Path(os.environ.get("APPDATA", Path.home()))
    return base / "GhodratVPN"


APP_DIR = Path(os.environ.get("GHODRAT_DATA_DIR") or _data_dir())
APP_DIR.mkdir(parents=True, exist_ok=True)

APP_NAME = "Ghodrat VPN"
APP_TITLE = "قدرت | Ghodrat VPN"
ICON_PATH = ROOT / "favicon.ico"
ENGINE_EXE = ROOT / "engine" / "sing-box.exe"
CONFIG_PATH = APP_DIR / "config.json"
PID_PATH = APP_DIR / "engine.pid"
SETTINGS_PATH = APP_DIR / "settings.json"
LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(exist_ok=True)
APP_LOG = LOG_DIR / "log"
LOG_PATH = LOG_DIR / "engine.log"
DOMAIN_CACHE = APP_DIR / "api_domain.txt"
DNS_CACHE = APP_DIR / "dns_cache.json"
SECRETS_PATH = APP_DIR / "secrets.bin"
CACHE_DB = APP_DIR / "cache.db"
LAST_LOCATION = APP_DIR / "last_location.json"
WG_KEYS_PATH = APP_DIR / "wg_keys.json"

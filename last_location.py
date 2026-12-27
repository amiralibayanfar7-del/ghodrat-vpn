"""Remembers the last location and user preferences."""
from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass
from typing import Optional

from paths import LAST_LOCATION, SETTINGS_PATH


@dataclass
class UserSettings:
    mode: str = "proxy"          # "proxy" (no admin, no TUN conflicts) or "tun" (full system)
    bypass_iran: bool = True     # Direct route for .ir domains and LAN
    language: str = "fa"         # "fa" or "en"
    dark_mode: bool = True
    ws_protocol: str = "wireguard"  # "wireguard" (blazing fast, bypasses SNI blocks) or "https"


def save(country: str, dc_id: int) -> None:
    try:
        LAST_LOCATION.write_text(json.dumps({"country": country, "id": dc_id}), encoding="utf-8")
    except OSError:
        logging.warning("Could not save the last location", exc_info=True)


def load() -> Optional[tuple]:
    """(country, datacenter id), or None if nothing usable is saved."""
    try:
        d = json.loads(LAST_LOCATION.read_text(encoding="utf-8"))
        return d["country"], d["id"]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def save_settings(settings: UserSettings) -> None:
    try:
        SETTINGS_PATH.write_text(json.dumps(asdict(settings), indent=2), encoding="utf-8")
    except OSError:
        logging.warning("Could not save settings", exc_info=True)


def load_settings() -> UserSettings:
    try:
        data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        ws_proto = data.get("ws_protocol", "wireguard")
        return UserSettings(
            mode=data.get("mode", "proxy") if data.get("mode") in ("proxy", "tun") else "proxy",
            bypass_iran=bool(data.get("bypass_iran", True)),
            language=data.get("language", "fa") if data.get("language") in ("fa", "en") else "fa",
            dark_mode=bool(data.get("dark_mode", True)),
            ws_protocol=ws_proto if ws_proto in ("wireguard", "https") else "wireguard",
        )
    except (OSError, ValueError, TypeError):
        return UserSettings()

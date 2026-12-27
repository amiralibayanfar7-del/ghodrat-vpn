"""System tray icon for Ghodrat VPN."""
from __future__ import annotations

import logging
from typing import Callable

import pystray
from PIL import Image, ImageDraw

from paths import APP_NAME, ICON_PATH


def _icon_image() -> Image.Image:
    if ICON_PATH.is_file():
        try:
            with Image.open(ICON_PATH) as icon:
                return icon.convert("RGBA")
        except Exception:  # noqa: BLE001
            logging.exception("Could not read %s", ICON_PATH)
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((4, 4, 60, 60), fill=(16, 185, 129, 255))
    # Lightning bolt
    d.polygon([(35, 14), (20, 35), (31, 35), (27, 50), (44, 29), (33, 29)], fill=(255, 255, 255, 255))
    return img


class TrayIcon:
    def __init__(self, on_show: Callable[[], None], on_quit: Callable[[], None]):
        menu = pystray.Menu(
            pystray.MenuItem("نمایش / Show", lambda: on_show(), default=True),
            pystray.MenuItem("خروج / Quit", lambda: on_quit()),
        )
        self.icon = pystray.Icon(APP_NAME, _icon_image(), APP_NAME, menu)
        self.icon.run_detached()

    def stop(self) -> None:
        self.icon.stop()

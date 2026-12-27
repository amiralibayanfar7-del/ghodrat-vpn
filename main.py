"""Entry point for Ghodrat VPN (قدرت)."""
import ctypes
import logging
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate() -> bool:
    """Relaunch as administrator when TUN mode is requested."""
    if getattr(sys, "frozen", False):
        args = sys.argv[1:]
    else:
        args = [str(Path(sys.argv[0]).resolve()), *sys.argv[1:]]
    params = " ".join(f'"{a}"' for a in args)
    exe = Path(sys.executable)
    if exe.name.lower() == "python.exe" and exe.with_name("pythonw.exe").exists():
        exe = exe.with_name("pythonw.exe")
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", str(exe), params, str(HERE), 1)
    return rc > 32


def main() -> None:
    if os.name != "nt":
        sys.exit("Ghodrat VPN is Windows-only.")
    os.chdir(HERE)
    import logsetup

    logsetup.setup()
    try:
        import single_instance

        if not single_instance.claim():
            return
        import flet as ft
        from ui import app

        ft.run(app)
    except Exception:
        logging.exception("Ghodrat VPN crashed")
        ctypes.windll.user32.MessageBoxW(None, "Ghodrat VPN crashed. See logs\\log.", "Ghodrat VPN", 0x10)


if __name__ == "__main__":
    main()

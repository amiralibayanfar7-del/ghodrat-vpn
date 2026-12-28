"""Runs and supervises sing-box safely for Ghodrat VPN without killing other VPN processes."""
from __future__ import annotations

import atexit
import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

import psutil

from amnezia_relay import AmneziaRelay
from config_builder import PROXY_PORT, build_config, build_v2ray_config, build_wireguard_config
from net_utils import is_valid_public_ip, resolve_hosts, resolve_one, set_system_proxy
from paths import CONFIG_PATH, ENGINE_EXE, LOG_PATH, PID_PATH
from windscribe_api import ProxyCreds

NO_WINDOW = 0x08000000


class EngineError(Exception):
    pass


@dataclass
class ConnectTarget:
    label: str
    hostnames: list
    creds: Optional[ProxyCreds] = None
    mode: str = "proxy"
    bypass_iran: bool = True
    v2ray_outbound: Optional[dict] = None
    wireguard_endpoint: Optional[dict] = None


def _log_tail(n: int = 15) -> str:
    try:
        return "\n".join(LOG_PATH.read_text(errors="ignore").splitlines()[-n:])
    except OSError:
        return ""


def app_process_names() -> list:
    names = {os.path.basename(sys.executable).lower(), "python.exe", "pythonw.exe"}
    return sorted(names)


def _kill_own_orphan() -> None:
    """Only terminate a leftover sing-box process that Ghodrat VPN itself started."""
    try:
        if not PID_PATH.is_file():
            return
        pid = int(PID_PATH.read_text(encoding="utf-8").strip())
        if psutil.pid_exists(pid):
            proc = psutil.Process(pid)
            if "sing-box" in proc.name().lower():
                proc.terminate()
                proc.wait(timeout=3)
    except Exception:  # noqa: BLE001
        pass
    finally:
        PID_PATH.unlink(missing_ok=True)


def reset_network() -> None:
    """Clean up Ghodrat VPN's own engine, restore system proxy, and flush DNS."""
    _kill_own_orphan()
    set_system_proxy(False)
    if os.name == "nt":
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=NO_WINDOW)


atexit.register(lambda: set_system_proxy(False))


class Engine:
    """on_event(kind, message): kinds are 'reconnecting', 'restored', 'lost'."""

    def __init__(self, on_event: Optional[Callable[..., None]] = None):
        self.proc: Optional[subprocess.Popen] = None
        self.on_event = on_event
        self.target: Optional[ConnectTarget] = None
        self._hosts: list = []
        self._relays: list[AmneziaRelay] = []
        self._stopping = False
        self._gen = 0

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _emit(self, kind: str, msg: str = "") -> None:
        if self.on_event:
            self.on_event(kind, msg)

    def start(self, target: ConnectTarget) -> None:
        if not ENGINE_EXE.is_file():
            raise EngineError(f"Engine not found: {ENGINE_EXE}\nRun: python fetch_engine.py")
        self.stop()
        _kill_own_orphan()
        self.target = target
        self._hosts = [] if (target.v2ray_outbound or target.wireguard_endpoint) else resolve_hosts(target.hostnames)
        self._stopping = False
        self._launch()
        if target.mode == "proxy":
            set_system_proxy(True, port=PROXY_PORT, bypass_iran=target.bypass_iran)
        self._gen += 1
        threading.Thread(target=self._supervise, args=(self._gen,), daemon=True).start()

    def _launch(self) -> None:
        t = self.target
        assert t is not None
        LOG_PATH.unlink(missing_ok=True)
        wg_ep = t.wireguard_endpoint or (
            t.v2ray_outbound.get("_wireguard_endpoint")
            if isinstance(t.v2ray_outbound, dict)
            else None
        )
        if wg_ep is not None:
            self._stop_relays()
            ep = json.loads(json.dumps(wg_ep))
            use_amnezia = bool(ep.pop("_amnezia_junk", False))
            for peer in ep.get("peers") or []:
                addr = str(peer.get("address") or "")
                if addr and not is_valid_public_ip(addr):
                    resolved = resolve_one(addr)
                    if resolved:
                        peer["address"] = resolved
                if use_amnezia and peer.get("address") and peer.get("port"):
                    relay = AmneziaRelay(str(peer["address"]), int(peer["port"]))
                    r_ip, r_port = relay.start()
                    self._relays.append(relay)
                    peer["address"] = r_ip
                    peer["port"] = r_port
            cfg = build_wireguard_config(
                ep,
                str(LOG_PATH),
                app_process_names(),
                mode=t.mode,
                bypass_iran=t.bypass_iran,
            )
        elif t.v2ray_outbound is not None:
            ob = json.loads(json.dumps(t.v2ray_outbound))
            srv = str(ob.get("server") or "")
            if srv and not is_valid_public_ip(srv):
                resolved = resolve_one(srv)
                if resolved:
                    if "tls" in ob and isinstance(ob["tls"], dict) and not ob["tls"].get("server_name"):
                        ob["tls"]["server_name"] = srv
                    ob["server"] = resolved
            cfg = build_v2ray_config(
                ob,
                str(LOG_PATH),
                app_process_names(),
                mode=t.mode,
                bypass_iran=t.bypass_iran,
            )
        else:
            assert t.creds is not None
            cfg = build_config(
                self._hosts,
                t.creds.username,
                t.creds.password,
                str(LOG_PATH),
                app_process_names(),
                mode=t.mode,
                bypass_iran=t.bypass_iran,
            )
        CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        try:
            check = subprocess.run(
                [str(ENGINE_EXE), "check", "-c", str(CONFIG_PATH)],
                capture_output=True,
                text=True,
                creationflags=NO_WINDOW,
            )
            if check.returncode != 0:
                raise EngineError("Config check failed:\n" + (check.stdout + check.stderr).strip())
            self.proc = subprocess.Popen(
                [str(ENGINE_EXE), "run", "-c", str(CONFIG_PATH)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=NO_WINDOW,
            )
            PID_PATH.write_text(str(self.proc.pid), encoding="utf-8")
            deadline = time.time() + 20
            while time.time() < deadline:
                if self.proc.poll() is not None:
                    raise EngineError("Engine exited early:\n" + _log_tail())
                try:
                    if "sing-box started" in LOG_PATH.read_text(errors="ignore"):
                        return
                except OSError:
                    pass
                time.sleep(0.25)
            self._kill()
            raise EngineError("Engine did not start in time:\n" + _log_tail())
        finally:
            CONFIG_PATH.unlink(missing_ok=True)

    def _supervise(self, gen: int) -> None:
        while True:
            proc = self.proc
            if proc is None or gen != self._gen:
                return
            proc.wait()
            if self._stopping or gen != self._gen:
                return
            self._emit("reconnecting", "The engine stopped; restarting…")
            last = "Unknown error"
            for attempt in range(3):
                time.sleep(1 + attempt * 2)
                if self._stopping or gen != self._gen:
                    return
                try:
                    self._launch()
                    self._emit("restored")
                    break
                except Exception as e:  # noqa: BLE001
                    last = str(e)
            else:
                set_system_proxy(False)
                self._emit("lost", last)
                return

    def _stop_relays(self) -> None:
        for relay in self._relays:
            relay.stop()
        self._relays.clear()

    def _kill(self) -> None:
        self._stop_relays()
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        PID_PATH.unlink(missing_ok=True)

    def stop(self) -> None:
        self._stopping = True
        self._gen += 1
        self._kill()
        self.proc = None
        if self.target is None or self.target.mode == "proxy":
            set_system_proxy(False)

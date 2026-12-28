"""Network utilities for Ghodrat VPN:
- DoH-first DNS resolution with ISP sinkhole/private IP filtering (blocks 10.10.34.x poisoning)
- Persistent DNS cache
- Windows System Proxy management (no admin required)
- Async TLS handshake latency probing
"""
from __future__ import annotations

import asyncio
import ctypes
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

from config_builder import PROBE_PORT, PROXY_PORT, ResolvedHost
from paths import DNS_CACHE

_KNOWN: dict[str, str] = {}
_NO_PROXY = urllib.request.ProxyHandler({})

DOH_ENDPOINTS = (
    "https://1.1.1.1/dns-query?name={name}&type=A",
    "https://dns.google/resolve?name={name}&type=A",
    "https://9.9.9.9:5053/dns-query?name={name}&type=A",
)


def is_valid_public_ip(ip_str: str) -> bool:
    """Return True only for routable public IPv4 addresses (rejects ISP sinkholes like 10.10.34.35)."""
    try:
        ip = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if ip.version != 4:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    # Explicitly reject CGNAT 100.64.0.0/10
    if ip in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return True


def _load_dns_cache() -> None:
    if _KNOWN:
        return
    try:
        if DNS_CACHE.is_file():
            data = json.loads(DNS_CACHE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k, v in data.items():
                    if isinstance(k, str) and isinstance(v, str) and is_valid_public_ip(v):
                        _KNOWN[k] = v
    except (OSError, ValueError):
        pass


def _save_dns_cache() -> None:
    try:
        DNS_CACHE.parent.mkdir(parents=True, exist_ok=True)
        DNS_CACHE.write_text(json.dumps(_KNOWN, indent=2), encoding="utf-8")
    except OSError:
        pass


def _doh_a(name: str, opener=None) -> Optional[str]:
    op = opener or urllib.request.build_opener(_NO_PROXY)
    for tmpl in DOH_ENDPOINTS:
        url = tmpl.format(name=name)
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        try:
            with op.open(req, timeout=4) as r:
                doc = json.loads(r.read().decode("utf-8", "replace"))
            for ans in doc.get("Answer") or []:
                if ans.get("type") == 1 and is_valid_public_ip(str(ans.get("data", ""))):
                    return str(ans["data"]).strip()
        except Exception:  # noqa: BLE001
            continue
    return None


def resolve_one(host: str, opener=None) -> Optional[str]:
    """Resolve hostname using DoH first to bypass ISP DNS poisoning (e.g. 10.10.34.35),
    then fall back to system DNS (only if public IP), then cached IP."""
    _load_dns_cache()
    ip = _doh_a(host, opener=opener)
    if not ip:
        try:
            candidate = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
            if is_valid_public_ip(candidate):
                ip = candidate
        except OSError:
            ip = None
    if ip and is_valid_public_ip(ip):
        _KNOWN[host] = ip
        _save_dns_cache()
        return ip
    return _KNOWN.get(host)


def resolve_hosts(hostnames: list) -> list[ResolvedHost]:
    with ThreadPoolExecutor(max_workers=min(len(hostnames) or 1, 8)) as ex:
        ips = list(ex.map(resolve_one, hostnames))
    out = [ResolvedHost(h, ip) for h, ip in zip(hostnames, ips) if ip]
    if not out:
        raise OSError("Could not resolve any server IP (DoH and DNS failed or returned blocked IPs).")
    return out


def public_ip_via_tunnel(timeout: float = 8.0) -> str:
    """Verify tunnel connectivity through the engine's local probe listener."""
    proxy = f"http://127.0.0.1:{PROBE_PORT}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    last_err: Optional[Exception] = None
    for url in ("https://api.ipify.org", "https://icanhazip.com", "http://api.ipify.org"):
        try:
            with opener.open(url, timeout=timeout) as r:
                ip = r.read().decode().strip()
                if ip:
                    return ip
        except Exception as e:  # noqa: BLE001
            last_err = e
    assert last_err is not None
    raise last_err


# ---------- Windows System Proxy ----------

_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_PROXY_OVERRIDE = "localhost;127.*;10.*;172.16.*;192.168.*;*.local;*.ir;<local>"
_prev_proxy: Optional[tuple[int, str, str]] = None


def _notify_wininet() -> None:
    if os.name != "nt":
        return
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
    except Exception:  # noqa: BLE001
        pass


def set_system_proxy(enable: bool, port: int = PROXY_PORT, bypass_iran: bool = True) -> None:
    """Enable or disable Windows user-level HTTP/HTTPS proxy without admin rights."""
    global _prev_proxy
    if os.name != "nt":
        return
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _REG_PATH, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
        if enable:
            if _prev_proxy is None:
                try:
                    en = winreg.QueryValueEx(key, "ProxyEnable")[0]
                except FileNotFoundError:
                    en = 0
                try:
                    srv = winreg.QueryValueEx(key, "ProxyServer")[0]
                except FileNotFoundError:
                    srv = ""
                try:
                    ovr = winreg.QueryValueEx(key, "ProxyOverride")[0]
                except FileNotFoundError:
                    ovr = ""
                _prev_proxy = (int(en), str(srv), str(ovr))
            override = _PROXY_OVERRIDE if bypass_iran else "localhost;127.*;10.*;192.168.*;<local>"
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"127.0.0.1:{port}")
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, override)
        else:
            if _prev_proxy is not None:
                en, srv, ovr = _prev_proxy
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, en)
                if srv:
                    winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, srv)
                if ovr:
                    winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, ovr)
                _prev_proxy = None
            else:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    _notify_wininet()


# ---------- Latency Probing ----------

intercepted: list = []
_TLS = ssl.create_default_context()


async def _handshake_ms(host: str, port: int = 443, samples: int = 2) -> Optional[int]:
    """Best TLS-handshake time in ms over resolved public IP."""
    ip = await asyncio.to_thread(resolve_one, host)
    if not ip:
        return None
    loop = asyncio.get_running_loop()
    best = None
    for _ in range(samples):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            t0 = time.perf_counter()
            await asyncio.wait_for(loop.sock_connect(sock, (ip, port)), 2.5)
            if time.perf_counter() - t0 < 0.002:
                intercepted.append((ip, sock.getsockname()[0]))
            t0 = time.perf_counter()
            _r, writer = await asyncio.wait_for(
                asyncio.open_connection(sock=sock, ssl=_TLS, server_hostname=host), 4.0
            )
        except (OSError, asyncio.TimeoutError):
            sock.close()
            break
        ms = max(1, round((time.perf_counter() - t0) * 1000))
        best = ms if best is None else min(best, ms)
        writer.transport.abort()
    return best


async def best_latency_async(hostnames: list) -> Optional[int]:
    vals = await asyncio.gather(*(_handshake_ms(h) for h in hostnames[:2]))
    return min((v for v in vals if v is not None), default=None)


async def tcp_ping_async(host: str, port: int = 443, timeout: float = 3.0) -> Optional[int]:
    """TCP connect latency in ms for V2Ray/sing-box nodes (resolves via DoH if needed)."""
    ip = host if is_valid_public_ip(host) else await asyncio.to_thread(resolve_one, host)
    if not ip:
        return None
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        t0 = time.perf_counter()
        await asyncio.wait_for(loop.sock_connect(sock, (ip, port)), timeout)
        return max(1, round((time.perf_counter() - t0) * 1000))
    except (OSError, asyncio.TimeoutError):
        return None
    finally:
        sock.close()


def _free_ports(count: int) -> list[int]:
    ports: list[int] = []
    socks: list[socket.socket] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    return ports


def probe_v2ray_nodes(nodes: list, engine_exe: Path, timeout: float = 5.0) -> dict[str, Optional[int]]:
    """Measure real end-to-end tunnel latency (ms) for V2Ray/WireGuard nodes via one sing-box process."""
    if not nodes or not engine_exe.is_file():
        return {}
    ports = _free_ports(len(nodes))
    inbounds, outbounds, endpoints, rules = [], [{"type": "direct", "tag": "direct"}], [], []
    for i, n in enumerate(nodes):
        in_tag, out_tag = f"in-{i}", f"out-{i}"
        inbounds.append({"type": "mixed", "tag": in_tag, "listen": "127.0.0.1", "listen_port": ports[i]})
        ob = dict(n.outbound)
        ob["tag"] = out_tag
        if ob.get("type") == "wireguard":
            endpoints.append(ob)
        else:
            srv = str(ob.get("server") or "").strip()
            if srv and not is_valid_public_ip(srv):
                resolved = resolve_one(srv)
                if resolved:
                    if isinstance(ob.get("tls"), dict) and not ob["tls"].get("server_name"):
                        ob["tls"]["server_name"] = srv
                    ob["server"] = resolved
            outbounds.append(ob)
        rules.append({"inbound": [in_tag], "action": "route", "outbound": out_tag})

    cfg: dict = {
        "log": {"level": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "direct"},
    }
    if endpoints:
        cfg["endpoints"] = endpoints

    tf = Path(tempfile.gettempdir()) / f"ghodrat_probe_{os.getpid()}.json"
    tf.write_text(json.dumps(cfg), encoding="utf-8")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        [str(engine_exe), "run", "-c", str(tf)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
    )
    results: dict[str, Optional[int]] = {n.id: None for n in nodes}
    try:
        deadline = time.perf_counter() + 3.0
        ready = False
        while time.perf_counter() < deadline:
            if proc.poll() is not None:
                return results
            try:
                with socket.create_connection(("127.0.0.1", ports[0]), timeout=0.15):
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)
        if not ready:
            return results

        def _check(idx_node: tuple[int, object]) -> tuple[str, Optional[int]]:
            idx, node = idx_node
            p = f"http://127.0.0.1:{ports[idx]}"
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": p, "https": p}))
            t0 = time.perf_counter()
            try:
                with opener.open("https://www.gstatic.com/generate_204", timeout=timeout) as r:
                    if r.status in (200, 204):
                        return node.id, max(1, round((time.perf_counter() - t0) * 1000))
            except Exception:  # noqa: BLE001
                pass
            return node.id, None

        with ThreadPoolExecutor(max_workers=min(len(nodes), 16)) as ex:
            for nid, ms in ex.map(_check, enumerate(nodes)):
                results[nid] = ms
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        tf.unlink(missing_ok=True)
    return results

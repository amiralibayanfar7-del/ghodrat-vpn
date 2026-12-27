"""Builds the sing-box config (sing-box 1.12+ format) for Ghodrat VPN.
Supports both System Proxy mode (no admin, no TUN conflicts) and TUN mode (ADSL-optimized MTU).
"""
from __future__ import annotations

from dataclasses import dataclass

from paths import CACHE_DB

TUN_NAME = "GhodratTUN"
TUN_V4 = "172.19.0.1"
TUN_V6 = "fdfe:dcba:9876::1"
TUN_MTU = 1400  # Optimized for ADSL/PPPoE lines to avoid fragmentation
FAKE_IP_RANGE = "198.18.0.0/15"
PROXY_PORT = 10808
PROBE_PORT = 20808
PROXY_TAG = "proxy"
ALWAYS_REAL_DNS = ("msftncsi.com", "msftconnecttest.com")


@dataclass(frozen=True)
class ResolvedHost:
    hostname: str
    address: str


def parent_domain(host: str) -> str:
    labels = host.strip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) > 2 else host.strip(".")


def build_config(
    hosts: list,
    username: str,
    password: str,
    log_path: str,
    app_process_names: list,
    port: int = 443,
    mode: str = "proxy",
    bypass_iran: bool = True,
) -> dict:
    """Build a sing-box configuration for either 'proxy' or 'tun' mode."""
    if not hosts:
        raise ValueError("At least one proxy host is required.")
    if mode not in ("proxy", "tun"):
        raise ValueError(f"Unsupported mode: {mode}")

    outbounds, members = [], []
    for i, h in enumerate(hosts):
        tag = PROXY_TAG if len(hosts) == 1 else f"ws-{i + 1}"
        members.append(tag)
        outbounds.append({
            "type": "http",
            "tag": tag,
            "server": h.address,
            "server_port": port,
            "username": username,
            "password": password,
            "tls": {"enabled": True, "server_name": h.hostname},
            "connect_timeout": "8s",
        })

    if len(hosts) > 1:
        outbounds.append({
            "type": "urltest",
            "tag": PROXY_TAG,
            "outbounds": members,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "1m",
            "tolerance": 150,
            "interrupt_exist_connections": True,
        })
    outbounds.append({"type": "direct", "tag": "direct"})

    real_dns = sorted({parent_domain(h.hostname) for h in hosts} | set(ALWAYS_REAL_DNS))
    dns_rules = [
        {"query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"},
        {"domain_suffix": real_dns, "action": "route", "server": "dns-remote"},
    ]
    if bypass_iran:
        dns_rules.append({"domain_suffix": [".ir"], "action": "route", "server": "dns-local"})
    if mode == "tun":
        dns_rules.append({"query_type": ["A"], "action": "route", "server": "dns-fake", "rewrite_ttl": 60})

    rules = [{"action": "sniff"}]
    if mode == "tun":
        rules.extend([
            {"protocol": "dns", "action": "hijack-dns"},
            {"port": 53, "action": "hijack-dns"},
        ])
    rules.append({"inbound": ["probe-in"], "action": "route", "outbound": PROXY_TAG})
    if app_process_names:
        rules.append({"process_name": list(app_process_names), "action": "route", "outbound": "direct"})
    rules.append({"ip_is_private": True, "action": "route", "outbound": "direct"})
    if bypass_iran:
        rules.append({"domain_suffix": [".ir"], "action": "route", "outbound": "direct"})
    if mode == "tun":
        rules.append({"network": "udp", "action": "reject"})

    inbounds = [
        {"type": "mixed", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": PROBE_PORT},
    ]
    if mode == "tun":
        inbounds.insert(0, {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": TUN_NAME,
            "address": [f"{TUN_V4}/30", f"{TUN_V6}/126"],
            "mtu": TUN_MTU,
            "auto_route": True,
            "strict_route": True,
            "stack": "mixed",
        })
    else:
        inbounds.insert(0, {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": PROXY_PORT,
            "set_system_proxy": False,
        })

    dns_servers = [
        {"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": PROXY_TAG},
        {"type": "local", "tag": "dns-local"},
    ]
    if mode == "tun":
        dns_servers.append({"type": "fakeip", "tag": "dns-fake", "inet4_range": FAKE_IP_RANGE})

    return {
        "log": {"level": "info", "timestamp": True, "output": log_path},
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": "dns-remote",
            "strategy": "ipv4_only",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": PROXY_TAG,
            "auto_detect_interface": True,
            "find_process": True,
            "default_domain_resolver": "dns-remote",
        },
        "experimental": {
            "cache_file": {"enabled": True, "path": str(CACHE_DB), "store_fakeip": mode == "tun"},
        },
    }


def build_v2ray_config(
    outbound: dict,
    log_path: str,
    app_process_names: list,
    mode: str = "proxy",
    bypass_iran: bool = True,
) -> dict:
    """Build a sing-box configuration for a VLESS/VMess/Trojan/SS outbound."""
    if mode not in ("proxy", "tun"):
        raise ValueError(f"Unsupported mode: {mode}")

    proxy_ob = dict(outbound)
    proxy_ob["tag"] = PROXY_TAG
    outbounds = [proxy_ob, {"type": "direct", "tag": "direct"}]

    dns_rules = [
        {"query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"},
        {"domain_suffix": list(ALWAYS_REAL_DNS), "action": "route", "server": "dns-remote"},
    ]
    if bypass_iran:
        dns_rules.append({"domain_suffix": [".ir"], "action": "route", "server": "dns-local"})
    if mode == "tun":
        dns_rules.append({"query_type": ["A"], "action": "route", "server": "dns-fake", "rewrite_ttl": 60})

    rules = [{"action": "sniff"}]
    if mode == "tun":
        rules.extend([
            {"protocol": "dns", "action": "hijack-dns"},
            {"port": 53, "action": "hijack-dns"},
        ])
    rules.append({"inbound": ["probe-in"], "action": "route", "outbound": PROXY_TAG})
    if app_process_names:
        rules.append({"process_name": list(app_process_names), "action": "route", "outbound": "direct"})
    rules.append({"ip_is_private": True, "action": "route", "outbound": "direct"})
    if bypass_iran:
        rules.append({"domain_suffix": [".ir"], "action": "route", "outbound": "direct"})
    if mode == "tun":
        rules.append({"network": "udp", "action": "reject"})

    inbounds = [
        {"type": "mixed", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": PROBE_PORT},
    ]
    if mode == "tun":
        inbounds.insert(0, {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": TUN_NAME,
            "address": [f"{TUN_V4}/30", f"{TUN_V6}/126"],
            "mtu": TUN_MTU,
            "auto_route": True,
            "strict_route": True,
            "stack": "mixed",
        })
    else:
        inbounds.insert(0, {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": PROXY_PORT,
            "set_system_proxy": False,
        })

    dns_servers = [
        {"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": PROXY_TAG},
        {"type": "local", "tag": "dns-local"},
    ]
    if mode == "tun":
        dns_servers.append({"type": "fakeip", "tag": "dns-fake", "inet4_range": FAKE_IP_RANGE})

    return {
        "log": {"level": "info", "timestamp": True, "output": log_path},
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": "dns-remote",
            "strategy": "ipv4_only",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": PROXY_TAG,
            "auto_detect_interface": True,
            "find_process": True,
            "default_domain_resolver": "dns-remote",
        },
        "experimental": {
            "cache_file": {"enabled": True, "path": str(CACHE_DB), "store_fakeip": mode == "tun"},
        },
    }

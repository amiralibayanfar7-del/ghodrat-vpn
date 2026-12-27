"""Parser and storage for VLESS, VMess, Trojan, Shadowsocks links and subscription URLs."""
from __future__ import annotations

import base64
import json
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from typing import Optional

from paths import APP_DIR

NODES_PATH = APP_DIR / "nodes.json"


@dataclass
class V2RayNode:
    id: str
    name: str
    protocol: str
    server: str
    port: int
    outbound: dict


def _b64_decode(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.b64decode(s).decode("utf-8", errors="replace")


def _apply_transport_and_tls(outbound: dict, params: dict, default_sni: str) -> None:
    net = (params.get("type") or params.get("net") or "tcp").lower()
    host = params.get("host") or ""
    path = params.get("path") or "/"
    if net == "ws":
        ws_headers = {"Host": host} if host else {}
        outbound["transport"] = {"type": "ws", "path": path, "headers": ws_headers}
    elif net == "grpc":
        outbound["transport"] = {"type": "grpc", "service_name": params.get("serviceName") or path.lstrip("/")}
    elif net == "httpupgrade":
        outbound["transport"] = {"type": "httpupgrade", "path": path, **({"host": host} if host else {})}

    sec = (params.get("security") or "").lower()
    if sec in ("tls", "reality"):
        sni = params.get("sni") or host or default_sni
        tls: dict = {"enabled": True, "server_name": sni}
        if params.get("allowInsecure") in ("1", "true", "True") or params.get("insecure") in ("1", "true"):
            tls["insecure"] = True
        alpn = params.get("alpn")
        if alpn:
            tls["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
        fp = params.get("fp") or ("chrome" if sec == "reality" else "")
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        if sec == "reality":
            tls["reality"] = {
                "enabled": True,
                "public_key": params.get("pbk") or "",
                "short_id": params.get("sid") or "",
            }
        outbound["tls"] = tls


def parse_vless(link: str, idx: int = 0) -> V2RayNode:
    u = urllib.parse.urlparse(link.strip())
    if u.scheme.lower() != "vless" or not u.hostname or not u.username:
        raise ValueError("Invalid VLESS link.")
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    port = u.port or 443
    name = urllib.parse.unquote(u.fragment or "").strip() or f"VLESS {u.hostname}:{port}"
    outbound: dict = {
        "type": "vless",
        "tag": "proxy",
        "server": u.hostname,
        "server_port": port,
        "uuid": urllib.parse.unquote(u.username),
    }
    flow = q.get("flow")
    if flow:
        outbound["flow"] = flow
    _apply_transport_and_tls(outbound, q, u.hostname)
    return V2RayNode(id=f"node-{idx}-{u.hostname}-{port}", name=name, protocol="vless", server=u.hostname, port=port, outbound=outbound)


def parse_trojan(link: str, idx: int = 0) -> V2RayNode:
    u = urllib.parse.urlparse(link.strip())
    if u.scheme.lower() != "trojan" or not u.hostname or not u.username:
        raise ValueError("Invalid Trojan link.")
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    q.setdefault("security", "tls")
    port = u.port or 443
    name = urllib.parse.unquote(u.fragment or "").strip() or f"Trojan {u.hostname}:{port}"
    outbound: dict = {
        "type": "trojan",
        "tag": "proxy",
        "server": u.hostname,
        "server_port": port,
        "password": urllib.parse.unquote(u.username),
    }
    _apply_transport_and_tls(outbound, q, u.hostname)
    return V2RayNode(id=f"node-{idx}-{u.hostname}-{port}", name=name, protocol="trojan", server=u.hostname, port=port, outbound=outbound)


def parse_vmess(link: str, idx: int = 0) -> V2RayNode:
    raw = link.strip()[len("vmess://"):]
    cfg = json.loads(_b64_decode(raw))
    server = str(cfg.get("add") or "").strip()
    port = int(cfg.get("port") or 443)
    uuid = str(cfg.get("id") or "").strip()
    if not server or not uuid:
        raise ValueError("Invalid VMess link.")
    name = str(cfg.get("ps") or "").strip() or f"VMess {server}:{port}"
    outbound: dict = {
        "type": "vmess",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "uuid": uuid,
        "security": str(cfg.get("scy") or "auto"),
        "alter_id": int(cfg.get("aid") or 0),
    }
    params = {
        "type": str(cfg.get("net") or "tcp"),
        "host": str(cfg.get("host") or ""),
        "path": str(cfg.get("path") or "/"),
        "security": str(cfg.get("tls") or ""),
        "sni": str(cfg.get("sni") or ""),
        "alpn": str(cfg.get("alpn") or ""),
        "fp": str(cfg.get("fp") or ""),
    }
    _apply_transport_and_tls(outbound, params, server)
    return V2RayNode(id=f"node-{idx}-{server}-{port}", name=name, protocol="vmess", server=server, port=port, outbound=outbound)


def parse_ss(link: str, idx: int = 0) -> V2RayNode:
    u = urllib.parse.urlparse(link.strip())
    if u.scheme.lower() != "ss":
        raise ValueError("Invalid Shadowsocks link.")
    name = urllib.parse.unquote(u.fragment or "").strip()
    if u.hostname and u.username:
        server = u.hostname
        port = u.port or 8388
        user_part = urllib.parse.unquote(u.username)
        if ":" in user_part:
            method, password = user_part.split(":", 1)
        elif u.password:
            method, password = user_part, urllib.parse.unquote(u.password)
        else:
            decoded = _b64_decode(user_part)
            method, password = decoded.split(":", 1)
    else:
        body = link.strip()[len("ss://"):].split("#", 1)[0]
        decoded = _b64_decode(body)
        creds, hostport = decoded.rsplit("@", 1)
        method, password = creds.split(":", 1)
        server, port_s = hostport.rsplit(":", 1)
        port = int(port_s)
    name = name or f"SS {server}:{port}"
    outbound = {
        "type": "shadowsocks",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "method": method,
        "password": password,
    }
    return V2RayNode(id=f"node-{idx}-{server}-{port}", name=name, protocol="ss", server=server, port=port, outbound=outbound)


def parse_wireguard_conf(text: str, idx: int = 0) -> V2RayNode:
    """Parse a standard WireGuard .conf ([Interface] + [Peer]) into a sing-box endpoint node."""
    section = ""
    iface: dict[str, str] = {}
    peer: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        low = line.lower()
        if low == "[interface]":
            section = "interface"
            continue
        if low == "[peer]":
            section = "peer"
            continue
        if "=" not in line:
            continue
        k, v = [p.strip() for p in line.split("=", 1)]
        if section == "interface":
            iface[k.lower()] = v
        elif section == "peer":
            peer[k.lower()] = v

    priv = iface.get("privatekey", "")
    addr_raw = iface.get("address", "")
    pub = peer.get("publickey", "")
    endpoint = peer.get("endpoint", "")
    if not (priv and addr_raw and pub and endpoint):
        raise ValueError("Invalid WireGuard config: missing PrivateKey, Address, PublicKey, or Endpoint.")

    host, _, port_s = endpoint.rpartition(":")
    host = host.strip("[]")
    port = int(port_s) if port_s.isdigit() else 51820
    addresses = [a.strip() for a in addr_raw.split(",") if a.strip()]
    v4_only = [a for a in addresses if ":" not in a] or addresses[:1]

    wg_peer: dict = {
        "address": host,
        "port": port,
        "public_key": pub,
        "persistent_keepalive_interval": int(peer.get("persistentkeepalive") or 25),
        "allowed_ips": ["0.0.0.0/0", "::/0"],
    }
    if peer.get("presharedkey"):
        wg_peer["pre_shared_key"] = peer["presharedkey"]

    ep = {
        "type": "wireguard",
        "tag": "proxy",
        "address": v4_only,
        "private_key": priv,
        "mtu": int(iface.get("mtu") or 1380),
        "peers": [wg_peer],
    }
    return V2RayNode(
        id=f"node-{idx}-{host}-{port}",
        name=f"WireGuard {host}:{port}",
        protocol="wireguard",
        server=host,
        port=port,
        outbound={"_wireguard_endpoint": ep},
    )


def parse_links(text: str, start_idx: int = 0) -> list[V2RayNode]:
    """Parse VLESS/VMess/Trojan/SS links or a WireGuard .conf block."""
    if "[interface]" in text.lower() and "[peer]" in text.lower():
        try:
            return [parse_wireguard_conf(text, start_idx)]
        except Exception:  # noqa: BLE001
            return []
    nodes: list[V2RayNode] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        try:
            idx = start_idx + len(nodes)
            if low.startswith("vless://"):
                nodes.append(parse_vless(line, idx))
            elif low.startswith("vmess://"):
                nodes.append(parse_vmess(line, idx))
            elif low.startswith("trojan://"):
                nodes.append(parse_trojan(line, idx))
            elif low.startswith("ss://"):
                nodes.append(parse_ss(line, idx))
        except Exception:  # noqa: BLE001
            continue
    return nodes


def fetch_subscription(url: str, timeout: float = 12.0, start_idx: int = 0) -> list[V2RayNode]:
    """Fetch a subscription URL (base64 or plain links) and parse all valid nodes."""
    req = urllib.request.Request(
        url.strip(),
        headers={"User-Agent": "GhodratVPN/1.1"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace").strip()
    if "://" not in raw:
        try:
            raw = _b64_decode(raw)
        except Exception:  # noqa: BLE001
            pass
    return parse_links(raw, start_idx=start_idx)


def save_nodes(nodes: list[V2RayNode]) -> None:
    try:
        NODES_PATH.parent.mkdir(parents=True, exist_ok=True)
        NODES_PATH.write_text(json.dumps([asdict(n) for n in nodes], indent=2), encoding="utf-8")
    except OSError:
        pass


def load_nodes() -> list[V2RayNode]:
    try:
        if not NODES_PATH.is_file():
            return []
        raw = json.loads(NODES_PATH.read_text(encoding="utf-8"))
        return [V2RayNode(**item) for item in raw if isinstance(item, dict)]
    except (OSError, ValueError, TypeError):
        return []

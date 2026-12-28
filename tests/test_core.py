import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

os.environ["GHODRAT_DATA_DIR"] = tempfile.mkdtemp()
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import windscribe_api as w  # noqa: E402
from config_builder import PROXY_PORT, TUN_MTU, TUN_NAME, WG_MTU, ResolvedHost, build_config, build_v2ray_config, build_wireguard_config, parent_domain  # noqa: E402
from last_location import UserSettings, load_settings, save_settings  # noqa: E402
from net_utils import is_valid_public_ip, resolve_one  # noqa: E402
from v2ray_parser import parse_links  # noqa: E402


class FakeResp:
    def __init__(self, body, status=200):
        self.status, self._b = status, body.encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    def __init__(self, routes, fail_hosts=()):
        self.routes, self.fail_hosts, self.requests = routes, fail_hosts, []

    def open(self, req, timeout=0):
        self.requests.append(req)
        url = req.full_url
        if any(h in url for h in self.fail_hosts):
            raise urllib.error.URLError("blocked")
        for key, resp in self.routes.items():
            if key in url:
                return resp if isinstance(resp, FakeResp) else FakeResp(json.dumps(resp))
        raise urllib.error.URLError("no route " + url)


SERVERS = [
    {
        "id": 2,
        "name": "Poland",
        "country_code": "PL",
        "premium_only": 0,
        "groups": [
            {
                "id": 20,
                "city": "Warsaw",
                "nick": "Mazovia",
                "pro": 0,
                "hosts": [
                    {"hostname": "a.totallyacdn.com", "weight": 1},
                    {"hostname": "b.totallyacdn.com", "weight": 5},
                    {"hostname": "c.totallyacdn.com", "weight": 3},
                    {"hostname": "d.totallyacdn.com", "weight": 4},
                    {"hostname": "e.totallyacdn.com", "weight": 2},
                ],
            },
            {"id": 21, "city": "Empty", "nick": "", "pro": 0, "hosts": []},
        ],
    },
    {
        "id": 1,
        "name": "Albania",
        "country_code": "AL",
        "premium_only": 0,
        "groups": [
            {"id": 10, "city": "Tirana", "nick": "", "pro": 1, "hosts": [{"hostname": "t.totallyacdn.com", "weight": 1}]}
        ],
    },
]


class DnsAndSinkholeTests(unittest.TestCase):
    def test_rejects_isp_sinkhole_and_private_ips(self):
        self.assertFalse(is_valid_public_ip("10.10.34.35"))
        self.assertFalse(is_valid_public_ip("10.10.34.34"))
        self.assertFalse(is_valid_public_ip("192.168.1.1"))
        self.assertFalse(is_valid_public_ip("172.16.0.5"))
        self.assertFalse(is_valid_public_ip("127.0.0.1"))
        self.assertFalse(is_valid_public_ip("100.64.0.1"))
        self.assertFalse(is_valid_public_ip("0.0.0.0"))
        self.assertFalse(is_valid_public_ip("not-an-ip"))
        self.assertTrue(is_valid_public_ip("8.8.8.8"))
        self.assertTrue(is_valid_public_ip("1.1.1.1"))

    def test_doh_skips_sinkhole_answer_and_uses_next_provider(self):
        op = FakeOpener(
            {
                "1.1.1.1": {"Answer": [{"type": 1, "data": "10.10.34.35"}]},
                "dns.google": {"Answer": [{"type": 1, "data": "104.16.132.229"}]},
            }
        )
        ip = resolve_one("us-central-152.totallyacdn.com", opener=op)
        self.assertEqual(ip, "104.16.132.229")


class SigningAndParsingTests(unittest.TestCase):
    def test_client_auth_hash(self):
        self.assertEqual(
            w.client_auth_hash(1700000000),
            hashlib.md5(("952b4412f002315aa50751032fcaab03" + "1700000000").encode()).hexdigest(),
        )

    def test_server_list_and_creds(self):
        locs = w.parse_server_list(SERVERS)
        self.assertEqual([l.name for l in locs], ["Albania", "Poland"])
        warsaw = locs[1].datacenters[0]
        self.assertEqual(
            warsaw.tunnel_hostnames,
            ["b.totallyacdn.com", "d.totallyacdn.com", "c.totallyacdn.com", "e.totallyacdn.com"],
        )
        c = w.parse_creds(
            {"username": base64.b64encode(b"user").decode(), "password": base64.b64encode(b"p@ss").decode()}
        )
        self.assertEqual((c.username, c.password), ("user", "p@ss"))


class ConfigTests(unittest.TestCase):
    def test_tun_mode_config(self):
        hosts = [ResolvedHost("h1.totallyacdn.com", "203.0.113.1"), ResolvedHost("h2.totallyacdn.com", "203.0.113.2")]
        c = build_config(hosts, "u", "p", "log.txt", ["python.exe"], mode="tun", bypass_iran=True)
        tun = c["inbounds"][0]
        self.assertEqual(tun["type"], "tun")
        self.assertEqual(tun["interface_name"], TUN_NAME)
        self.assertEqual(tun["mtu"], TUN_MTU)
        self.assertIn({"domain_suffix": [".ir"], "action": "route", "outbound": "direct"}, c["route"]["rules"])
        self.assertEqual(c["route"]["rules"][-1], {"network": "udp", "action": "reject"})

    def test_proxy_mode_config(self):
        hosts = [ResolvedHost("h1.totallyacdn.com", "203.0.113.1")]
        c = build_config(hosts, "u", "p", "log.txt", ["python.exe"], mode="proxy", bypass_iran=False)
        mixed = c["inbounds"][0]
        self.assertEqual(mixed["type"], "mixed")
        self.assertEqual(mixed["listen_port"], PROXY_PORT)
        self.assertNotIn({"domain_suffix": [".ir"], "action": "route", "outbound": "direct"}, c["route"]["rules"])

    def test_parent_domain(self):
        self.assertEqual(parent_domain("us-central-001.totallyacdn.com"), "totallyacdn.com")


class SettingsTests(unittest.TestCase):
    def test_save_and_load_settings(self):
        s = UserSettings(mode="tun", bypass_iran=False, language="en", dark_mode=False)
        save_settings(s)
        loaded = load_settings()
        self.assertEqual(loaded, s)


class SingleInstanceTests(unittest.TestCase):
    def test_claim_does_not_raise(self):
        if os.name == "nt":
            import single_instance
            self.assertIsInstance(single_instance.claim(), bool)


class V2RayParserTests(unittest.TestCase):
    def test_parse_vless_reality_trojan_and_vmess(self):
        vmess_payload = base64.b64encode(
            json.dumps({"v": "2", "ps": "DE-VMess", "add": "1.2.3.4", "port": "443", "id": "11111111-1111-1111-1111-111111111111", "net": "ws", "host": "cdn.example.com", "path": "/ws", "tls": "tls"}).encode()
        ).decode()
        text = "\n".join([
            "vless://22222222-2222-2222-2222-222222222222@5.6.7.8:443?security=reality&sni=www.google.com&pbk=PUBKEY&sid=abcd&fp=chrome#RealityNode",
            f"vmess://{vmess_payload}",
            "trojan://secretpass@9.10.11.12:443?sni=trojan.example.com#TrojanNode",
        ])
        nodes = parse_links(text)
        self.assertEqual(len(nodes), 3)
        self.assertEqual(nodes[0].name, "RealityNode")
        self.assertEqual(nodes[0].outbound["tls"]["reality"]["public_key"], "PUBKEY")
        self.assertEqual(nodes[1].name, "DE-VMess")
        self.assertEqual(nodes[1].outbound["transport"]["type"], "ws")
        self.assertEqual(nodes[2].protocol, "trojan")
        cfg = build_v2ray_config(nodes[0].outbound, "log.txt", ["python.exe"], mode="proxy", bypass_iran=True)
        self.assertEqual(cfg["outbounds"][0]["type"], "vless")
        self.assertEqual(cfg["inbounds"][0]["listen_port"], PROXY_PORT)

    def test_parse_wireguard_conf_and_build_config(self):
        conf = """
[Interface]
PrivateKey = cLvZAAOdfNyDmjrpLRXXsJT26bu/t0fv3joOT72Bs3I=
Address = 100.64.0.2/32, fd00::2/128

[Peer]
PublicKey = aNkXKwbYNE2cI+NUhUZX59zcRk+HG09iN1nE75aUXzA=
PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Endpoint = 198.44.142.51:443
"""
        nodes = parse_links(conf)
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].protocol, "wireguard")
        ep = nodes[0].outbound["_wireguard_endpoint"]
        cfg = build_wireguard_config(ep, "log.txt", ["python.exe"], mode="tun", bypass_iran=True)
        self.assertEqual(cfg["endpoints"][0]["type"], "wireguard")
        self.assertEqual(cfg["endpoints"][0]["mtu"], WG_MTU)
        self.assertNotIn({"network": "udp", "action": "reject"}, cfg["route"]["rules"])

    def test_parse_mobile_server_list_with_wg_nodes(self):
        data = [
            {
                "id": 3,
                "name": "Germany",
                "country_code": "DE",
                "premium_only": 0,
                "groups": [
                    {
                        "id": 30,
                        "city": "Frankfurt",
                        "nick": "Castle",
                        "pro": 0,
                        "nodes": [
                            {
                                "hostname": "de-040.totallyacdn.com",
                                "ip": "146.70.62.65",
                                "ip2": "146.70.62.66",
                                "ip3": "146.70.62.67",
                                "wg_pubkey": "ServerPubKey123=",
                                "weight": 1,
                            }
                        ],
                    }
                ],
            }
        ]
        locs = w.parse_server_list(data)
        self.assertEqual(len(locs), 1)
        dc = locs[0].datacenters[0]
        self.assertEqual(len(dc.wg_nodes), 1)
        self.assertEqual(dc.wg_nodes[0].endpoint_ip, "146.70.62.66")
        self.assertEqual(dc.wg_nodes[0].wg_pubkey, "ServerPubKey123=")

    def test_parse_mob_v2_group_level_wg_fields(self):
        data = [
            {
                "id": 4,
                "name": "US Central",
                "country_code": "US",
                "premium_only": 0,
                "groups": [
                    {
                        "id": 40,
                        "city": "Dallas",
                        "nick": "BBQ",
                        "pro": 0,
                        "wg_pubkey": "DallasPubKey=",
                        "wg_endpoint": "dfw-86-wg.whiskergalaxy.com",
                        "ping_ip": "192.0.2.10",
                    }
                ],
            }
        ]
        locs = w.parse_server_list(data)
        self.assertEqual(len(locs), 1)
        dc = locs[0].datacenters[0]
        self.assertEqual(dc.wg_nodes[0].hostname, "dfw-86-wg.whiskergalaxy.com")
        self.assertEqual(dc.wg_nodes[0].wg_pubkey, "DallasPubKey=")
        self.assertEqual(dc.wg_nodes[0].endpoint_ip, "192.0.2.10")

    def test_probe_v2ray_nodes_missing_engine_and_free_ports(self):
        from pathlib import Path
        import net_utils
        ports = net_utils._free_ports(3)
        self.assertEqual(len(ports), 3)
        self.assertEqual(len(set(ports)), 3)
        nodes = parse_links("vless://22222222-2222-2222-2222-222222222222@5.6.7.8:443?security=reality&sni=www.google.com&pbk=PUBKEY&sid=abcd&fp=chrome#R1")
        self.assertEqual(net_utils.probe_v2ray_nodes(nodes, Path("nonexistent_sing_box.exe")), {})

    def test_render_nature_background(self):
        from ui_theme import render_nature_background

        dark_png = render_nature_background(dark=True)
        light_png = render_nature_background(dark=False)
        self.assertTrue(dark_png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertTrue(light_png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(len(dark_png), 5000)
        self.assertGreater(len(light_png), 5000)
        self.assertNotEqual(dark_png, light_png)

    def test_amnezia_relay_prepends_junk_packets(self):
        import socket
        from amnezia_relay import AmneziaRelay

        remote = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        remote.bind(("127.0.0.1", 0))
        remote.settimeout(2.0)
        r_port = remote.getsockname()[1]

        relay = AmneziaRelay("127.0.0.1", r_port, junk_count=4, junk_min=40, junk_max=80)
        l_ip, l_port = relay.start()
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(2.0)
        try:
            hs = b"\x01\x00\x00\x00" + b"A" * 144
            client.sendto(hs, (l_ip, l_port))
            received = []
            for _ in range(5):
                pkt, src = remote.recvfrom(4096)
                received.append(pkt)
            self.assertEqual(len(received), 5)
            for junk in received[:4]:
                self.assertTrue(40 <= len(junk) <= 80)
            self.assertEqual(received[4], hs)
            remote.sendto(b"\x02\x00\x00\x00" + b"B" * 88, src)
            reply, _ = client.recvfrom(4096)
            self.assertEqual(reply, b"\x02\x00\x00\x00" + b"B" * 88)
        finally:
            client.close()
            relay.stop()
            remote.close()


if __name__ == "__main__":
    unittest.main()

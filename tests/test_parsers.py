from __future__ import annotations

import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from vpn_audit.parsers import parse_profile_file, parse_share_link, parse_text


class ParserTests(unittest.TestCase):
    def test_vless_uri_keeps_only_endpoint_metadata(self) -> None:
        secret = "00000000-1111-2222-3333-444444444444"
        node = parse_share_link(
            f"vless://{secret}@vpn.example:443?security=tls&type=ws#Amsterdam%20Home",
            "Happ",
        )
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(
            (node.protocol, node.host, node.port), ("vless", "vpn.example", 443)
        )
        self.assertEqual(node.name, "Amsterdam Home")
        self.assertEqual(node.clients, ("Happ",))
        self.assertNotIn(secret, repr(node))

    def test_vmess_base64_uri(self) -> None:
        payload = (
            base64.urlsafe_b64encode(
                json.dumps(
                    {
                        "add": "vmess.example",
                        "port": "8443",
                        "ps": "VMess test",
                        "id": "vmess-secret-uuid",
                        "net": "ws",
                        "path": "/socket",
                        "tls": "tls",
                    }
                ).encode()
            )
            .decode()
            .rstrip("=")
        )
        node = parse_share_link(f"vmess://{payload}", "v2rayN")
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(
            (node.protocol, node.host, node.port, node.name),
            ("vmess", "vmess.example", 8443, "VMess test"),
        )
        assert node.core_outbound is not None
        self.assertEqual(node.core_outbound["uuid"], "vmess-secret-uuid")
        self.assertEqual(node.core_outbound["transport"]["type"], "ws")
        self.assertNotIn("vmess-secret-uuid", repr(node))

    def test_vless_link_builds_temporary_sing_box_outbound(self) -> None:
        node = parse_share_link(
            "vless://uuid-secret@edge.example:443?security=tls&type=ws&"
            "sni=cdn.example&host=cdn.example&path=%2Fsocket#EU",
            "Happ",
        )
        self.assertIsNotNone(node)
        assert node is not None and node.core_outbound is not None
        self.assertEqual(node.core_outbound["uuid"], "uuid-secret")
        self.assertEqual(node.core_outbound["tls"]["server_name"], "cdn.example")
        self.assertEqual(node.core_outbound["transport"]["path"], "/socket")
        self.assertNotIn("uuid-secret", repr(node))

    def test_shadowsocks_base64_uri(self) -> None:
        payload = (
            base64.urlsafe_b64encode(
                b"chacha20-ietf-poly1305:top-secret@ss.example:8388"
            )
            .decode()
            .rstrip("=")
        )
        node = parse_share_link(f"ss://{payload}#NL", "Clash Verge")
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(
            (node.protocol, node.host, node.port, node.name),
            ("ss", "ss.example", 8388, "NL"),
        )
        self.assertNotIn("top-secret", repr(node))

    def test_subscription_body_base64(self) -> None:
        links = (
            "vless://uuid@one.example:443#one\ntrojan://password@two.example:443#two"
        )
        encoded = base64.b64encode(links.encode()).decode()
        nodes = parse_text(encoded, "Hiddify")
        self.assertEqual({node.host for node in nodes}, {"one.example", "two.example"})

    def test_subscription_url_is_not_treated_as_a_proxy(self) -> None:
        self.assertEqual(parse_text("https://sub.example/user/token", "Happ"), [])

    def test_http_proxy_uri_drops_authentication(self) -> None:
        node = parse_share_link("http://user:secret@proxy.example:3128#HTTP", "NekoRay")
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(
            (node.protocol, node.host, node.port), ("http", "proxy.example", 3128)
        )
        self.assertNotIn("secret", repr(node))

    def test_clash_yaml_profiles(self) -> None:
        yaml_text = """
proxies:
  - name: Amsterdam
    type: trojan
    server: edge.example
    port: 443
    password: never-store-this
  - name: Helsinki
    type: socks5
    server: 2001:db8::8
    port: 1080
"""
        nodes = parse_text(yaml_text, "Clash Verge")
        self.assertEqual({node.host for node in nodes}, {"edge.example", "2001:db8::8"})
        trojan = next(node for node in nodes if node.host == "edge.example")
        assert trojan.core_outbound is not None
        self.assertEqual(trojan.core_outbound["password"], "never-store-this")
        self.assertTrue(all("never-store-this" not in repr(node) for node in nodes))

    def test_xray_json_outbound(self) -> None:
        config = {
            "outbounds": [
                {
                    "tag": "Frankfurt",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "xray.example", "port": 443}]},
                }
            ]
        }
        nodes = parse_text(json.dumps(config), "NekoRay")
        self.assertEqual(len(nodes), 1)
        self.assertEqual(
            (nodes[0].host, nodes[0].port, nodes[0].name),
            ("xray.example", 443, "Frankfurt"),
        )

    def test_wireguard_endpoint_is_discovered(self) -> None:
        config = """
[Interface]
PrivateKey = private-key-must-not-leak
Address = 10.8.0.2/32
[Peer]
PublicKey = peer-public-key
AllowedIPs = 0.0.0.0/0
Endpoint = [2001:db8::9]:51820
"""
        nodes = parse_text(config, "AmneziaVPN")
        self.assertEqual(len(nodes), 1)
        self.assertEqual(
            (nodes[0].protocol, nodes[0].host, nodes[0].port),
            ("wireguard", "2001:db8::9", 51820),
        )
        self.assertIsNone(nodes[0].core_outbound)
        self.assertNotIn("private-key-must-not-leak", repr(nodes[0]))

    def test_sqlite_is_read_and_profile_values_are_parsed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "client.db"
            with sqlite3.connect(path) as database:
                database.execute("CREATE TABLE profiles (name TEXT, config TEXT)")
                database.execute(
                    "INSERT INTO profiles VALUES (?, ?)",
                    (
                        "row",
                        json.dumps(
                            {
                                "type": "vmess",
                                "server": "db.example",
                                "port": 2053,
                                "password": "not-a-secret-field-to-export",
                            }
                        ),
                    ),
                )
            database.close()
            nodes = parse_profile_file(path, "v2rayN")
            self.assertEqual(len(nodes), 1)
            self.assertEqual((nodes[0].host, nodes[0].port), ("db.example", 2053))
            self.assertNotIn("not-a-secret-field-to-export", repr(nodes[0]))


if __name__ == "__main__":
    unittest.main()

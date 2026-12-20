from __future__ import annotations

import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from vpn_audit.discovery import ScanReport, scan_profiles
from vpn_audit.models import Node, ProbeMethod, ProbeResult, ProbeStatus, merge_nodes
from vpn_audit.probe import ProbeConfig, probe_node, probe_nodes
from vpn_audit.report import export_report


class DiscoveryTests(unittest.TestCase):
    def test_explicit_profile_directory_is_scanned_and_deduplicated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "profiles.txt").write_text(
                "vless://uuid@edge.example:443#Amsterdam\n"
                "vless://different-uuid@edge.example:443#Amsterdam copy\n",
                encoding="utf-8",
            )
            report = scan_profiles([folder], include_defaults=False)
            self.assertEqual(len(report.nodes), 2)
            self.assertEqual({node.host for node in report.nodes}, {"edge.example"})
            self.assertTrue(
                all(node.clients == ("Другая папка",) for node in report.nodes)
            )
            self.assertEqual(report.profiles_found, 2)
            self.assertEqual(report.files_scanned, 1)

    def test_merge_preserves_clients_without_retaining_credentials(self) -> None:
        first = Node("NL", "vless", "edge.example", 443, ("Happ",))
        second = Node("Amsterdam", "vless", "edge.example", 443, ("v2rayN",))
        merged = merge_nodes([first, second])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].clients, ("Happ", "v2rayN"))
        self.assertIn("Amsterdam", merged[0].aliases)


class ProbeTests(unittest.TestCase):
    def test_tcp_listener_is_reported_as_reachable(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()

        def accept_one() -> None:
            try:
                connection, _address = listener.accept()
                connection.close()
            finally:
                listener.close()

        thread = threading.Thread(target=accept_one, daemon=True)
        thread.start()
        result = probe_node(
            Node("local test", "socks5", host, port),
            ProbeConfig(timeout_seconds=1, samples=1),
        )
        thread.join(timeout=1)
        self.assertEqual(result.status, ProbeStatus.REACHABLE)
        self.assertIsNotNone(result.latency_ms)
        self.assertEqual(result.jitter_ms, 0.0)

    def test_udp_profile_is_not_misclassified_by_a_tcp_check(self) -> None:
        result = probe_node(
            Node("wg", "wireguard", "127.0.0.1", 1),
            ProbeConfig(timeout_seconds=0.2, samples=1),
        )
        self.assertEqual(result.status, ProbeStatus.UNSUPPORTED)
        self.assertFalse(result.samples_ms)

    @patch("vpn_audit.probe.socket.create_connection")
    def test_partial_success_is_classified_as_unstable(self, create_connection) -> None:
        create_connection.side_effect = [MagicMock(), TimeoutError(), TimeoutError()]
        result = probe_node(
            Node("flaky", "vless", "edge.example", 443),
            ProbeConfig(timeout_seconds=0.2, samples=3),
        )
        self.assertEqual(result.status, ProbeStatus.SLOW)
        self.assertIn("1 из 3", result.message)

    def test_probe_results_keep_input_order(self) -> None:
        results = probe_nodes(
            [
                Node("udp", "tuic", "127.0.0.1", 1),
                Node("other udp", "hy2", "127.0.0.1", 2),
            ],
            ProbeConfig(samples=1),
        )
        self.assertEqual([item.node.name for item in results], ["udp", "other udp"])


class ReportTests(unittest.TestCase):
    def test_json_export_contains_no_raw_profile_or_local_path(self) -> None:
        node = Node(
            "Amsterdam",
            "vless",
            "edge.example",
            443,
            ("Happ",),
            core_outbound={"uuid": "private-profile-uuid", "password": "secret"},
        )
        second_profile = Node(
            "Amsterdam backup",
            "vless",
            "edge.example",
            443,
            ("Happ",),
            core_outbound={
                "uuid": "another-private-uuid",
                "password": "another-secret",
            },
        )
        scan = ScanReport(
            nodes=(node, second_profile),
            clients=("Happ",),
            files_scanned=1,
            profiles_found=2,
            warnings=(),
        )
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            export_report(
                output,
                (
                    ProbeResult(
                        node,
                        ProbeStatus.NOT_TESTED,
                        message="not probed in test",
                        method=ProbeMethod.PROXY_GET,
                        http_statuses=(204,),
                        target_host="ping.example",
                    ),
                ),
                scan,
            )
            content = output.read_text(encoding="utf-8")
            report = json.loads(content)
            self.assertEqual(report["results"][0]["host"], "edge.example")
            self.assertEqual(report["results"][0]["method"], "proxy_get")
            self.assertEqual(report["results"][0]["target_host"], "ping.example")
            self.assertEqual(report["scope"], ["proxy_get"])
            self.assertEqual(report["summary"]["unique_profiles"], 2)
            self.assertEqual(report["summary"]["unique_endpoints"], 1)
            self.assertNotIn("/tmp/", content)
            self.assertNotIn("password", content.casefold())
            self.assertNotIn("uuid", content.casefold())


if __name__ == "__main__":
    unittest.main()

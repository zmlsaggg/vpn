from __future__ import annotations

import socket
import threading
import unittest
from contextlib import nullcontext
from unittest.mock import MagicMock, patch

from vpn_audit.models import Node
from vpn_audit.singbox import (
    DEFAULT_SPEED_BYTES,
    SingBoxError,
    UnsupportedProfile,
    _https_request,
    _parse_https_url,
    _socks_connect,
    audit_tunnel,
    ping_via_proxy,
    speed_test,
)


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise ConnectionError("peer disconnected")
        chunks.extend(chunk)
    return bytes(chunks)


class SingBoxHelperTests(unittest.TestCase):
    def test_https_url_is_validated_and_idna_normalized(self) -> None:
        host, port, path, host_header = _parse_https_url(
            "https://bücher.example/check?q=hello world"
        )
        self.assertEqual(host, "xn--bcher-kva.example")
        self.assertEqual(port, 443)
        self.assertIn("q=hello%20world", path)
        self.assertEqual(host_header, "xn--bcher-kva.example")

    def test_non_https_targets_are_rejected(self) -> None:
        with self.assertRaises(SingBoxError):
            _parse_https_url("http://example.com/")

    @patch("vpn_audit.singbox._socks_connect")
    @patch("vpn_audit.singbox.ssl.create_default_context")
    def test_https_request_sends_head_and_does_not_count_a_body(
        self, create_context, socks_connect
    ) -> None:
        fake_socket = MagicMock()
        fake_socket.recv.return_value = (
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
        )
        fake_socket.__enter__.return_value = fake_socket
        context = MagicMock()
        context.wrap_socket.return_value = fake_socket
        create_context.return_value = context
        socks_connect.return_value = fake_socket

        status, received, _elapsed = _https_request(
            1080,
            "https://check.example/ping",
            timeout=1.0,
            method="HEAD",
        )

        self.assertEqual(status, 204)
        self.assertEqual(received, 0)
        sent_request = fake_socket.sendall.call_args.args[0]
        self.assertTrue(sent_request.startswith(b"HEAD /ping HTTP/1.1\r\n"))

    @patch("vpn_audit.singbox._https_request")
    @patch("vpn_audit.singbox._sing_box_session", return_value=nullcontext(1080))
    def test_proxy_ping_runs_repeated_https_samples_through_one_core(
        self, _session, https_request
    ) -> None:
        https_request.side_effect = [
            (204, 0, 0.100),
            (204, 0, 0.110),
            (204, 0, 0.120),
        ]
        node = Node(
            "profile",
            "vless",
            "edge.example",
            443,
            core_outbound={"type": "vless", "server": "edge.example"},
        )

        result = ping_via_proxy(
            node,
            binary="sing-box",
            test_url="https://check.example/ping",
            method="HEAD",
            timeout=3.0,
            samples=3,
        )

        self.assertEqual(result.target_host, "check.example")
        self.assertEqual(result.method, "HEAD")
        self.assertEqual(result.http_statuses, (204, 204, 204))
        self.assertEqual(result.samples_ms, (100.0, 110.0, 120.0))
        self.assertEqual(https_request.call_count, 3)
        self.assertTrue(
            all(
                call.kwargs["method"] == "HEAD" for call in https_request.call_args_list
            )
        )

    def test_socks5_connect_negotiation(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        failures: list[Exception] = []

        def serve_one() -> None:
            try:
                connection, _address = listener.accept()
                with connection:
                    self.assertEqual(_recv_exact(connection, 3), b"\x05\x01\x00")
                    connection.sendall(b"\x05\x00")
                    head = _recv_exact(connection, 5)
                    self.assertEqual(head[:4], b"\x05\x01\x00\x03")
                    host_length = head[4]
                    host = _recv_exact(connection, host_length).decode("ascii")
                    target_port = int.from_bytes(_recv_exact(connection, 2), "big")
                    self.assertEqual((host, target_port), ("example.com", 443))
                    connection.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            except Exception as error:  # noqa: BLE001 - report worker assertions to main thread
                failures.append(error)
            finally:
                listener.close()

        thread = threading.Thread(target=serve_one, daemon=True)
        thread.start()
        client = _socks_connect(port, "example.com", 443, timeout=1)
        client.close()
        thread.join(timeout=1)
        self.assertFalse(thread.is_alive())
        self.assertFalse(failures)

    def test_tunnel_check_rejects_profile_without_core_config(self) -> None:
        with self.assertRaises(UnsupportedProfile):
            audit_tunnel(Node("plain", "vless", "edge.example", 443))

    @patch("vpn_audit.singbox._direct_tls_probe", return_value=(False, None))
    @patch("vpn_audit.singbox._https_get", return_value=(204, 0, 0.15))
    @patch("vpn_audit.singbox._sing_box_session", return_value=nullcontext(1080))
    def test_tunnel_success_and_sni_warning_are_reported(
        self, _session, _https, _direct
    ) -> None:
        node = Node(
            "profile",
            "vless",
            "edge.example",
            443,
            core_outbound={"type": "vless", "server": "edge.example"},
        )
        result = audit_tunnel(node)
        self.assertTrue(result.success)
        self.assertEqual(result.http_status, 204)
        self.assertFalse(result.direct_tls_ok)
        self.assertIn("не доказывает блокировку ТСПУ", result.message)

    @patch(
        "vpn_audit.singbox._https_get",
        return_value=(200, DEFAULT_SPEED_BYTES, 1.0),
    )
    @patch("vpn_audit.singbox._sing_box_session", return_value=nullcontext(1080))
    def test_speed_test_uses_bounded_sample(self, _session, https_get) -> None:
        node = Node(
            "profile",
            "vless",
            "edge.example",
            443,
            core_outbound={"type": "vless", "server": "edge.example"},
        )
        result = speed_test(node)
        self.assertEqual(result.bytes_received, DEFAULT_SPEED_BYTES)
        self.assertAlmostEqual(
            result.megabits_per_second, DEFAULT_SPEED_BYTES * 8 / 1_000_000
        )
        self.assertEqual(
            https_get.call_args.kwargs["max_body_bytes"], DEFAULT_SPEED_BYTES
        )

    def test_speed_size_is_bounded(self) -> None:
        node = Node("plain", "vless", "edge.example", 443)
        with self.assertRaises(ValueError):
            speed_test(node, max_bytes=100 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()

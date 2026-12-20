from __future__ import annotations

import unittest

from vpn_audit.cli import build_parser
from vpn_audit.singbox import DEFAULT_PING_URL


class CliDefaultsTests(unittest.TestCase):
    def test_cli_defaults_to_proxy_get_ping(self) -> None:
        args = build_parser().parse_args(["--cli"])
        self.assertEqual(args.ping_method, "proxy-get")
        self.assertEqual(args.ping_url, DEFAULT_PING_URL)

    def test_tcp_is_explicitly_available_as_port_only_diagnostic(self) -> None:
        args = build_parser().parse_args(["--cli", "--ping-method", "tcp"])
        self.assertEqual(args.ping_method, "tcp")


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import unittest
from unittest.mock import patch

from vpn_audit.models import Node, ProbeMethod, ProbeStatus
from vpn_audit.probe import ProbeConfig, probe_node_via_proxy, probe_nodes_via_proxy
from vpn_audit.singbox import ProxyPingAudit, SingBoxNotFound


def _node(*, core: bool = True) -> Node:
    return Node(
        "NL profile",
        "vless",
        "edge.example",
        443,
        core_outbound={"type": "vless", "server": "edge.example"} if core else None,
    )


class ProxyProbeTests(unittest.TestCase):
    @patch("vpn_audit.probe.ping_via_proxy")
    def test_proxy_get_uses_median_and_reports_http_response(self, ping) -> None:
        ping.return_value = ProxyPingAudit(
            target_host="cp.cloudflare.com",
            method="GET",
            samples_ms=(95.0, 112.0, 99.0),
            http_statuses=(204, 204, 204),
            failures=(),
        )
        result = probe_node_via_proxy(
            _node(),
            binary="sing-box",
            test_url="https://cp.cloudflare.com/generate_204",
            method=ProbeMethod.PROXY_GET,
        )
        self.assertEqual(result.status, ProbeStatus.REACHABLE)
        self.assertEqual(result.method, ProbeMethod.PROXY_GET)
        self.assertEqual(result.latency_ms, 99.0)
        self.assertEqual(result.jitter_ms, 17.0)
        self.assertEqual(result.http_statuses, (204, 204, 204))
        self.assertEqual(result.target_host, "cp.cloudflare.com")
        self.assertIn("3/3 ответов", result.message)
        ping.assert_called_once()
        self.assertEqual(ping.call_args.kwargs["method"], "GET")

    @patch("vpn_audit.probe.ping_via_proxy")
    def test_proxy_head_partial_responses_are_unstable(self, ping) -> None:
        ping.return_value = ProxyPingAudit(
            target_host="check.example",
            method="HEAD",
            samples_ms=(88.0, 92.0),
            http_statuses=(204, 204),
            failures=("Истёк таймаут",),
        )
        result = probe_node_via_proxy(
            _node(),
            binary="sing-box",
            test_url="https://check.example/ping",
            method=ProbeMethod.PROXY_HEAD,
            config=ProbeConfig(samples=3),
        )
        self.assertEqual(result.status, ProbeStatus.SLOW)
        self.assertEqual(result.method, ProbeMethod.PROXY_HEAD)
        self.assertIn("часть попыток", result.message)
        self.assertEqual(ping.call_args.kwargs["method"], "HEAD")

    @patch("vpn_audit.probe.ping_via_proxy")
    def test_http_4xx_still_proves_request_reached_a_server(self, ping) -> None:
        ping.return_value = ProxyPingAudit(
            target_host="check.example",
            method="GET",
            samples_ms=(80.0, 82.0, 81.0),
            http_statuses=(403, 403, 403),
            failures=(),
        )
        result = probe_node_via_proxy(
            _node(),
            binary="sing-box",
            test_url="https://check.example/ping",
        )
        self.assertEqual(result.status, ProbeStatus.REACHABLE)
        self.assertIn("HTTP 403", result.message)

    @patch("vpn_audit.probe.ping_via_proxy")
    def test_http_5xx_is_target_error_not_a_dead_node(self, ping) -> None:
        ping.return_value = ProxyPingAudit(
            target_host="check.example",
            method="GET",
            samples_ms=(80.0, 82.0, 81.0),
            http_statuses=(503, 503, 503),
            failures=(),
        )
        result = probe_node_via_proxy(
            _node(),
            binary="sing-box",
            test_url="https://check.example/ping",
        )
        self.assertEqual(result.status, ProbeStatus.TARGET_ERROR)
        self.assertNotEqual(result.status, ProbeStatus.NO_RESPONSE)

    @patch("vpn_audit.probe.ping_via_proxy")
    def test_no_http_response_is_noted_without_claiming_node_is_dead(
        self, ping
    ) -> None:
        ping.return_value = ProxyPingAudit(
            target_host="check.example",
            method="GET",
            samples_ms=(),
            http_statuses=(),
            failures=("Истёк таймаут подключения",),
        )
        result = probe_node_via_proxy(
            _node(),
            binary="sing-box",
            test_url="https://check.example/ping",
        )
        self.assertEqual(result.status, ProbeStatus.NO_RESPONSE)
        self.assertIn("не доказывает", result.message)

    def test_unconvertible_profile_is_not_tested_as_dead(self) -> None:
        result = probe_node_via_proxy(
            _node(core=False),
            binary="sing-box",
            test_url="https://check.example/ping",
        )
        self.assertEqual(result.status, ProbeStatus.UNSUPPORTED)
        self.assertFalse(result.samples_ms)

    @patch("vpn_audit.probe.ping_via_proxy", side_effect=SingBoxNotFound("missing"))
    def test_missing_core_does_not_mark_profile_dead(self, _ping) -> None:
        result = probe_node_via_proxy(
            _node(),
            test_url="https://check.example/ping",
        )
        self.assertEqual(result.status, ProbeStatus.NOT_TESTED)

    @patch("vpn_audit.probe.find_sing_box", return_value=None)
    def test_batch_without_core_distinguishes_unsupported_and_untested(
        self, _find
    ) -> None:
        results = probe_nodes_via_proxy(
            [_node(), _node(core=False)],
            test_url="https://check.example/ping",
            method=ProbeMethod.PROXY_GET,
        )
        self.assertEqual(
            [result.status for result in results],
            [ProbeStatus.NOT_TESTED, ProbeStatus.UNSUPPORTED],
        )


if __name__ == "__main__":
    unittest.main()

"""Shared models; optional core credentials are hidden from repr and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from statistics import median
from typing import Any


@dataclass(frozen=True)
class Node:
    """Endpoint metadata plus an optional, hidden in-memory core outbound."""

    name: str
    protocol: str
    host: str
    port: int
    clients: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    # Temporary sing-box outbound used for proxy ping and explicit tunnel probes.
    # It may contain credentials, so keep it out of repr/comparisons and all exports.
    core_outbound: dict[str, Any] | None = field(
        default=None, repr=False, compare=False
    )
    core_profile_key: str = field(default="", repr=False, compare=False)

    @property
    def endpoint(self) -> str:
        host = (
            f"[{self.host}]"
            if ":" in self.host and not self.host.startswith("[")
            else self.host
        )
        return f"{host}:{self.port}"


class ProbeMethod(str, Enum):
    TCP = "tcp"
    PROXY_GET = "proxy_get"
    PROXY_HEAD = "proxy_head"


class ProbeStatus(str, Enum):
    REACHABLE = "reachable"
    SLOW = "slow"
    NO_RESPONSE = "no_response"
    TARGET_ERROR = "target_error"
    UNSUPPORTED = "unsupported"
    NOT_TESTED = "not_tested"


@dataclass(frozen=True)
class ProbeResult:
    node: Node
    status: ProbeStatus
    samples_ms: tuple[float, ...] = ()
    message: str = ""
    method: ProbeMethod = ProbeMethod.TCP
    http_statuses: tuple[int, ...] = ()
    target_host: str | None = None

    @property
    def latency_ms(self) -> float | None:
        if not self.samples_ms:
            return None
        return median(self.samples_ms)

    @property
    def jitter_ms(self) -> float | None:
        if not self.samples_ms:
            return None
        if len(self.samples_ms) == 1:
            return 0.0
        return max(self.samples_ms) - min(self.samples_ms)


def merge_nodes(nodes: list[Node] | tuple[Node, ...]) -> tuple[Node, ...]:
    """Collapse duplicate host/port checks while retaining profile labels and clients."""

    merged: dict[tuple[str, str, int, str], Node] = {}
    for node in nodes:
        key = (
            node.protocol.casefold(),
            node.host.casefold().rstrip("."),
            node.port,
            node.core_profile_key if node.core_outbound else "",
        )
        previous = merged.get(key)
        if previous is None:
            merged[key] = node
            continue

        clients = tuple(dict.fromkeys((*previous.clients, *node.clients)))
        labels = tuple(
            label
            for label in dict.fromkeys(
                (*previous.aliases, previous.name, *node.aliases, node.name)
            )
            if label
            and label.casefold() not in {node.host.casefold(), previous.host.casefold()}
        )
        meaningful = next(
            (
                label
                for label in labels
                if label.casefold() not in {"unknown", "unnamed"}
            ),
            previous.name,
        )
        merged[key] = Node(
            name=meaningful,
            protocol=previous.protocol,
            host=previous.host,
            port=previous.port,
            clients=clients,
            aliases=tuple(label for label in labels if label != meaningful),
            core_outbound=previous.core_outbound or node.core_outbound,
            core_profile_key=previous.core_profile_key or node.core_profile_key,
        )

    return tuple(
        sorted(
            merged.values(),
            key=lambda item: (item.name.casefold(), item.host.casefold(), item.port),
        )
    )

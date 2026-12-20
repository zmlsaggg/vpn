"""A conservative endpoint probe: TCP connect only, never VPN authentication."""

from __future__ import annotations

import socket
import statistics
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from .models import Node, ProbeResult, ProbeStatus
from .parsers import _TCP_PROTOCOLS


@dataclass(frozen=True)
class ProbeConfig:
    timeout_seconds: float = 2.0
    samples: int = 3
    slow_after_ms: float = 250.0
    jitter_after_ms: float = 100.0
    workers: int = 16

    def __post_init__(self) -> None:
        if not 0.1 <= self.timeout_seconds <= 15:
            raise ValueError("timeout_seconds must be between 0.1 and 15")
        if not 1 <= self.samples <= 10:
            raise ValueError("samples must be between 1 and 10")
        if not 1 <= self.workers <= 64:
            raise ValueError("workers must be between 1 and 64")


def _error_message(error: OSError) -> str:
    if isinstance(error, (TimeoutError, socket.timeout)):
        return "таймаут соединения"
    if isinstance(error, ConnectionRefusedError):
        return "порт отклонил соединение"
    if isinstance(error, socket.gaierror):
        return "не удалось разрешить имя сервера (DNS)"
    if isinstance(error, OSError) and error.errno in {101, 113, 10051, 10065}:
        return "сервер недоступен по сети"
    return "ошибка TCP-соединения"


def probe_node(node: Node, config: ProbeConfig | None = None) -> ProbeResult:
    """Measure TCP handshake latency to an endpoint, without sending payloads."""

    config = config or ProbeConfig()
    if node.protocol not in _TCP_PROTOCOLS:
        return ProbeResult(
            node=node,
            status=ProbeStatus.UNSUPPORTED,
            message="для этого протокола нужен UDP/QUIC или запуск VPN-ядра",
        )

    samples: list[float] = []
    last_error: OSError | None = None
    for _ in range(config.samples):
        started = time.perf_counter()
        try:
            with socket.create_connection(
                (node.host, node.port), timeout=config.timeout_seconds
            ):
                pass
            samples.append((time.perf_counter() - started) * 1000.0)
        except OSError as error:
            last_error = error

    if not samples:
        return ProbeResult(
            node=node,
            status=ProbeStatus.DEAD,
            message=_error_message(last_error)
            if last_error
            else "соединение не установлено",
        )

    latency = statistics.fmean(samples)
    jitter = max(samples) - min(samples) if len(samples) > 1 else 0.0
    partial = len(samples) < config.samples
    slow = (
        partial or latency >= config.slow_after_ms or jitter >= config.jitter_after_ms
    )
    if partial:
        message = (
            f"TCP ответил только на {len(samples)} из {config.samples} попыток; "
            "проверка VPN-авторизации не выполнялась"
        )
    elif slow:
        message = "TCP-порт отвечает, но задержка высокая или нестабильная"
    else:
        message = "TCP-порт отвечает; VPN-авторизация и передача трафика не проверялись"
    return ProbeResult(
        node=node,
        status=ProbeStatus.SLOW if slow else ProbeStatus.REACHABLE,
        samples_ms=tuple(samples),
        message=message,
    )


def probe_nodes(
    nodes: Iterable[Node],
    config: ProbeConfig | None = None,
    progress: Callable[[int, int, ProbeResult], None] | None = None,
) -> tuple[ProbeResult, ...]:
    """Probe nodes concurrently and return results in their original order."""

    config = config or ProbeConfig()
    ordered_nodes = tuple(nodes)
    if not ordered_nodes:
        return ()

    results: list[ProbeResult | None] = [None] * len(ordered_nodes)
    workers = min(config.workers, len(ordered_nodes))
    with ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="vpn-audit"
    ) as pool:
        pending = {
            pool.submit(probe_node, node, config): index
            for index, node in enumerate(ordered_nodes)
        }
        for completed, future in enumerate(as_completed(pending), start=1):
            index = pending[future]
            try:
                result = future.result()
            except Exception:  # noqa: BLE001 - isolate an unexpected worker failure
                result = ProbeResult(
                    node=ordered_nodes[index],
                    status=ProbeStatus.DEAD,
                    message="внутренняя ошибка проверки",
                )
            results[index] = result
            if progress:
                progress(completed, len(ordered_nodes), result)

    return tuple(result for result in results if result is not None)


def untested_results(nodes: Iterable[Node]) -> tuple[ProbeResult, ...]:
    return tuple(
        ProbeResult(
            node=node,
            status=ProbeStatus.NOT_TESTED,
            message="сетевая проверка отключена",
        )
        for node in nodes
    )

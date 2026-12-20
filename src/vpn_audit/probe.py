"""Profile checks: TCP reachability or an HTTP request through a VPN core."""

from __future__ import annotations

import socket
import statistics
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from .models import Node, ProbeMethod, ProbeResult, ProbeStatus
from .parsers import _TCP_PROTOCOLS
from .singbox import (
    DEFAULT_PING_TIMEOUT,
    SingBoxError,
    SingBoxNotFound,
    UnsupportedProfile,
    find_sing_box,
    ping_via_proxy,
)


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
        return "таймаут TCP-подключения"
    if isinstance(error, ConnectionRefusedError):
        return "порт отклонил TCP-соединение"
    if isinstance(error, socket.gaierror):
        return "не удалось разрешить имя VPN-узла по системному DNS"
    if isinstance(error, OSError) and error.errno in {101, 113, 10051, 10065}:
        return "сервер недоступен по сети"
    return "ошибка TCP-соединения"


def probe_node(node: Node, config: ProbeConfig | None = None) -> ProbeResult:
    """Measure TCP connect time only; this does not authenticate the VPN profile."""

    config = config or ProbeConfig()
    if node.protocol not in _TCP_PROTOCOLS:
        return ProbeResult(
            node=node,
            status=ProbeStatus.UNSUPPORTED,
            message="TCP connect не поддерживается этим UDP/QUIC-протоколом",
            method=ProbeMethod.TCP,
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
            status=ProbeStatus.NO_RESPONSE,
            message=(
                f"TCP connect не прошёл: {_error_message(last_error)}; "
                "это не проверка VPN-авторизации или трафика"
                if last_error
                else "TCP-соединение не установлено"
            ),
            method=ProbeMethod.TCP,
        )

    latency = statistics.median(samples)
    jitter = max(samples) - min(samples) if len(samples) > 1 else 0.0
    partial = len(samples) < config.samples
    slow = (
        partial or latency >= config.slow_after_ms or jitter >= config.jitter_after_ms
    )
    if partial:
        message = (
            f"TCP connect прошёл в {len(samples)} из {config.samples} попыток; "
            "проверка авторизации и трафика через VPN не выполнялась"
        )
    elif slow:
        message = "Медиана TCP connect высокая или разброс попыток велик"
    else:
        message = "TCP-порт ответил; VPN-авторизация и передача трафика не проверялись"
    return ProbeResult(
        node=node,
        status=ProbeStatus.SLOW if slow else ProbeStatus.REACHABLE,
        samples_ms=tuple(samples),
        message=message,
        method=ProbeMethod.TCP,
    )


def probe_node_via_proxy(
    node: Node,
    *,
    binary: str | Path | None = None,
    test_url: str,
    method: ProbeMethod = ProbeMethod.PROXY_GET,
    timeout: float = DEFAULT_PING_TIMEOUT,
    config: ProbeConfig | None = None,
) -> ProbeResult:
    """Probe a profile by making HTTPS requests through its sing-box outbound."""

    config = config or ProbeConfig()
    if method not in {ProbeMethod.PROXY_GET, ProbeMethod.PROXY_HEAD}:
        raise ValueError("proxy method must be proxy_get or proxy_head")
    if not node.core_outbound:
        return ProbeResult(
            node=node,
            status=ProbeStatus.UNSUPPORTED,
            message="для этого профиля не удалось собрать поддерживаемый sing-box outbound",
            method=method,
        )

    request_method = "HEAD" if method is ProbeMethod.PROXY_HEAD else "GET"
    try:
        audit = ping_via_proxy(
            node,
            binary=binary,
            test_url=test_url,
            method=request_method,
            timeout=timeout,
            samples=config.samples,
        )
    except SingBoxNotFound:
        return ProbeResult(
            node=node,
            status=ProbeStatus.NOT_TESTED,
            message="sing-box не найден; установите ядро или выберите TCP connect",
            method=method,
        )
    except UnsupportedProfile:
        return ProbeResult(
            node=node,
            status=ProbeStatus.UNSUPPORTED,
            message="для этого профиля не удалось собрать поддерживаемый sing-box outbound",
            method=method,
        )
    except (SingBoxError, OSError, ValueError) as error:
        return ProbeResult(
            node=node,
            status=ProbeStatus.NOT_TESTED,
            message=f"VPN-проверка не запущена: {error}",
            method=method,
        )

    statuses = audit.http_statuses
    samples = audit.samples_ms
    if not statuses:
        detail = audit.failures[-1] if audit.failures else "нет HTTP-ответа"
        return ProbeResult(
            node=node,
            status=ProbeStatus.NO_RESPONSE,
            message=(
                f"HTTPS-ответ через VPN не получен в {config.samples} попытках: {detail}. "
                "Это не доказывает, что сам узел выключен: проверьте URL, DNS, профиль и сеть."
            ),
            method=method,
            target_host=audit.target_host,
        )

    valid_responses = [status for status in statuses if 200 <= status < 500]
    server_errors = [status for status in statuses if status >= 500]
    latency = statistics.median(samples)
    jitter = max(samples) - min(samples) if len(samples) > 1 else 0.0
    partial = len(statuses) < config.samples
    if not valid_responses:
        status = ProbeStatus.TARGET_ERROR
        if server_errors:
            message = (
                f"Через VPN получен HTTP {server_errors[-1]} от тестового сервера; "
                "маршрут ответил, но этот результат не оценивает доступность других сайтов."
            )
        else:
            message = (
                f"Получен неполный HTTP-ответ ({statuses[-1]}); "
                "попробуйте другую цель проверки."
            )
    else:
        slow = (
            partial
            or bool(server_errors)
            or latency >= config.slow_after_ms
            or jitter >= config.jitter_after_ms
        )
        status = ProbeStatus.SLOW if slow else ProbeStatus.REACHABLE
        codes = ", ".join(str(code) for code in statuses)
        message = (
            f"HTTPS {request_method} через VPN: HTTP {codes}; "
            f"{len(statuses)}/{config.samples} ответов"
        )
        if partial:
            message += "; часть попыток не получила HTTP-ответ"
        if server_errors:
            message += "; тестовый сервер вернул HTTP 5xx"
        if latency >= config.slow_after_ms or jitter >= config.jitter_after_ms:
            message += "; высокая медиана или разброс"
        message += "."

    return ProbeResult(
        node=node,
        status=status,
        samples_ms=tuple(samples),
        message=message,
        method=method,
        http_statuses=tuple(statuses),
        target_host=audit.target_host,
    )


def probe_nodes(
    nodes: Iterable[Node],
    config: ProbeConfig | None = None,
    progress: Callable[[int, int, ProbeResult], None] | None = None,
) -> tuple[ProbeResult, ...]:
    """Probe TCP endpoints concurrently and return results in input order."""

    config = config or ProbeConfig()
    ordered_nodes = tuple(nodes)
    if not ordered_nodes:
        return ()

    results: list[ProbeResult | None] = [None] * len(ordered_nodes)
    workers = min(config.workers, len(ordered_nodes))
    with ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="vpn-audit-tcp"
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
                    status=ProbeStatus.NOT_TESTED,
                    message="внутренняя ошибка TCP-проверки",
                    method=ProbeMethod.TCP,
                )
            results[index] = result
            if progress:
                progress(completed, len(ordered_nodes), result)

    return tuple(result for result in results if result is not None)


def probe_nodes_via_proxy(
    nodes: Iterable[Node],
    *,
    binary: str | Path | None = None,
    test_url: str,
    method: ProbeMethod = ProbeMethod.PROXY_GET,
    timeout: float = DEFAULT_PING_TIMEOUT,
    config: ProbeConfig | None = None,
    workers: int = 8,
    progress: Callable[[int, int, ProbeResult], None] | None = None,
) -> tuple[ProbeResult, ...]:
    """Probe profiles through their own VPN tunnels with bounded concurrency."""

    config = config or ProbeConfig()
    if method not in {ProbeMethod.PROXY_GET, ProbeMethod.PROXY_HEAD}:
        raise ValueError("proxy method must be proxy_get or proxy_head")
    if not 1 <= workers <= 8:
        raise ValueError("workers must be between 1 and 8")
    if not 1 <= config.samples <= 5:
        raise ValueError("proxy checks support 1 to 5 samples")
    ordered_nodes = tuple(nodes)
    if not ordered_nodes:
        return ()

    executable = find_sing_box(binary)
    if not executable:
        results = tuple(
            ProbeResult(
                node=node,
                status=(
                    ProbeStatus.NOT_TESTED
                    if node.core_outbound
                    else ProbeStatus.UNSUPPORTED
                ),
                message=(
                    "sing-box не найден; установите ядро или выберите TCP connect"
                    if node.core_outbound
                    else "для профиля нет поддерживаемой core-конфигурации"
                ),
                method=method,
            )
            for node in ordered_nodes
        )
        if progress:
            for completed, result in enumerate(results, start=1):
                progress(completed, len(results), result)
        return results

    results: list[ProbeResult | None] = [None] * len(ordered_nodes)
    max_workers = min(workers, len(ordered_nodes))
    with ThreadPoolExecutor(
        max_workers=max_workers, thread_name_prefix="vpn-audit-proxy"
    ) as pool:
        pending = {
            pool.submit(
                probe_node_via_proxy,
                node,
                binary=executable,
                test_url=test_url,
                method=method,
                timeout=timeout,
                config=config,
            ): index
            for index, node in enumerate(ordered_nodes)
        }
        for completed, future in enumerate(as_completed(pending), start=1):
            index = pending[future]
            try:
                result = future.result()
            except Exception:  # noqa: BLE001 - isolate an unexpected worker failure
                result = ProbeResult(
                    node=ordered_nodes[index],
                    status=ProbeStatus.NOT_TESTED,
                    message="внутренняя ошибка VPN-проверки",
                    method=method,
                )
            results[index] = result
            if progress:
                progress(completed, len(ordered_nodes), result)

    return tuple(result for result in results if result is not None)


def untested_results(
    nodes: Iterable[Node],
    *,
    method: ProbeMethod = ProbeMethod.TCP,
    message: str = "сетевая проверка отключена",
) -> tuple[ProbeResult, ...]:
    return tuple(
        ProbeResult(
            node=node,
            status=ProbeStatus.NOT_TESTED,
            message=message,
            method=method,
        )
        for node in nodes
    )

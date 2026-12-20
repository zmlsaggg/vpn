"""Optional sing-box runtime for per-profile proxy pings and tunnel probes.

This module launches only a sing-box binary selected from PATH, SING_BOX_PATH,
or an explicit path. It writes a short-lived profile config to a private
temporary directory, exposes its SOCKS listener on loopback, performs bounded
HTTPS requests, then terminates the core and removes the config.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from .models import Node

DEFAULT_PING_URL = "https://cp.cloudflare.com/generate_204"
DEFAULT_PING_TIMEOUT = 7.0
DEFAULT_TUNNEL_URL = DEFAULT_PING_URL
DEFAULT_SPEED_URL = "https://speed.cloudflare.com/__down?bytes=5242880"
DEFAULT_SPEED_BYTES = 5 * 1024 * 1024


class SingBoxError(RuntimeError):
    """Safe-to-display sing-box startup/probe error."""


class SingBoxNotFound(SingBoxError):
    pass


class UnsupportedProfile(SingBoxError):
    pass


@dataclass(frozen=True)
class TunnelAudit:
    success: bool
    target: str
    http_status: int | None
    tunnel_ms: float | None
    direct_tls_ok: bool | None
    direct_tls_ms: float | None
    message: str


@dataclass(frozen=True)
class ProxyPingAudit:
    target_host: str
    method: str
    samples_ms: tuple[float, ...]
    http_statuses: tuple[int, ...]
    failures: tuple[str, ...]


@dataclass(frozen=True)
class SpeedResult:
    megabits_per_second: float
    bytes_received: int
    seconds: float
    http_status: int


def find_sing_box(explicit_path: str | Path | None = None) -> Path | None:
    """Locate a user-installed sing-box; the app does not download or install it."""

    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path).expanduser())
    environment_path = os.environ.get("SING_BOX_PATH")
    if environment_path:
        candidates.append(Path(environment_path).expanduser())

    on_path = shutil.which("sing-box") or shutil.which("sing-box.exe")
    if on_path:
        candidates.append(Path(on_path))

    executable_dir = Path(sys.executable).resolve().parent
    candidates.extend(executable_dir / name for name in ("sing-box.exe", "sing-box"))

    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate.resolve()
        except OSError:
            continue
    return None


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks: list[bytes] = []
    received = 0
    while received < length:
        chunk = sock.recv(length - received)
        if not chunk:
            raise SingBoxError("локальный SOCKS-порт закрыл соединение")
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def _socks_ready(port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            return _recv_exact(sock, 2) == b"\x05\x00"
    except (OSError, SingBoxError):
        return False


@contextmanager
def _sing_box_session(
    node: Node,
    binary: str | Path | None = None,
    *,
    startup_timeout: float = 8.0,
) -> Iterator[int]:
    if not node.core_outbound:
        raise UnsupportedProfile(
            "Для этого формата профиля пока нельзя безопасно собрать конфиг sing-box."
        )
    executable = find_sing_box(binary)
    if not executable:
        raise SingBoxNotFound(
            "sing-box не найден. Установите его и добавьте в PATH или укажите путь к бинарнику."
        )

    port = _free_loopback_port()
    outbound = copy.deepcopy(node.core_outbound)
    outbound["tag"] = "vpn-audit-out"
    config: dict[str, Any] = {
        "log": {"disabled": True},
        "inbounds": [
            {
                "type": "socks",
                "tag": "vpn-audit-in",
                "listen": "127.0.0.1",
                "listen_port": port,
            }
        ],
        "outbounds": [outbound],
        "route": {"final": "vpn-audit-out"},
    }

    process: subprocess.Popen[bytes] | None = None
    with tempfile.TemporaryDirectory(prefix="vpn-audit-") as temp_dir:
        config_path = Path(temp_dir) / "sing-box.json"
        try:
            config_path.write_text(
                json.dumps(config, separators=(",", ":")), encoding="utf-8"
            )
            try:
                config_path.chmod(0o600)
            except OSError:
                pass

            creation_flags = (
                getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            )
            process = subprocess.Popen(
                [str(executable), "run", "-c", str(config_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creation_flags,
                close_fds=True,
            )
            deadline = time.monotonic() + startup_timeout
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise SingBoxError(
                        "sing-box завершился при запуске; проверьте версию ядра и параметры профиля."
                    )
                if _socks_ready(port):
                    # The core has loaded its config. Remove secrets from disk while it runs.
                    try:
                        config_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                    yield port
                    return
                time.sleep(0.05)
            raise SingBoxError(
                "sing-box не поднял локальный SOCKS-порт за отведённое время."
            )
        except OSError as error:
            raise SingBoxError("Не удалось запустить sing-box.") from error
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    process.kill()
                    try:
                        process.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass


def _socks_connect(
    local_port: int, host: str, port: int, timeout: float
) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", local_port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if _recv_exact(sock, 2) != b"\x05\x00":
            raise SingBoxError(
                "локальный SOCKS-прокси не принял запрос без авторизации"
            )

        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            host_bytes = host.encode("idna")
            if len(host_bytes) > 255:
                raise SingBoxError("имя тестового сервера слишком длинное")
            target = b"\x03" + bytes((len(host_bytes),)) + host_bytes
        else:
            target = (
                (b"\x01" + address.packed)
                if address.version == 4
                else (b"\x04" + address.packed)
            )
        sock.sendall(b"\x05\x01\x00" + target + port.to_bytes(2, "big"))
        response = _recv_exact(sock, 4)
        if response[0] != 5 or response[1] != 0:
            reasons = {
                1: "общая ошибка SOCKS",
                2: "запрещено политикой прокси",
                3: "сеть недоступна через туннель",
                4: "адрес не найден через туннель",
                5: "порт тестового сервера недоступен через туннель",
                6: "истёк TTL SOCKS-запроса",
                7: "команда SOCKS не поддерживается",
                8: "тип адреса SOCKS не поддерживается",
            }
            raise SingBoxError(
                reasons.get(response[1], "SOCKS CONNECT завершился ошибкой")
            )
        address_type = response[3]
        if address_type == 1:
            _recv_exact(sock, 4)
        elif address_type == 3:
            address_length = _recv_exact(sock, 1)[0]
            _recv_exact(sock, address_length)
        elif address_type == 4:
            _recv_exact(sock, 16)
        else:
            raise SingBoxError("локальный SOCKS-прокси вернул неизвестный тип адреса")
        _recv_exact(sock, 2)
        return sock
    except Exception:
        sock.close()
        raise


def _parse_https_url(url: str) -> tuple[str, int, str, str]:
    try:
        parsed = urlsplit(url.strip())
        port = parsed.port if parsed.port is not None else 443
    except ValueError as error:
        raise SingBoxError("Некорректный тестовый URL.") from error
    if parsed.scheme.casefold() != "https" or not parsed.hostname:
        raise SingBoxError("Для туннельной проверки укажите HTTPS URL.")
    if parsed.username or parsed.password:
        raise SingBoxError("URL теста не должен содержать логин или пароль.")
    if not 1 <= port <= 65535:
        raise SingBoxError("Некорректный порт тестового URL.")
    host = parsed.hostname
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise SingBoxError("В тестовом URL некорректное имя сервера.") from error
        host_header_host = host
    else:
        host_header_host = f"[{host}]" if address.version == 6 else host
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if parsed.query:
        path += "?" + quote(parsed.query, safe="=&;%:@!$'()*+,/?-._~")
    host_header = host_header_host if port == 443 else f"{host_header_host}:{port}"
    return host, port, path, host_header


def validate_https_url(url: str) -> str:
    """Validate an HTTPS test target and return its normalized hostname."""

    return _parse_https_url(url)[0]


def _read_http_headers(sock: socket.socket, initial: bytes = b"") -> tuple[int, bytes]:
    data = bytearray(initial)
    while b"\r\n\r\n" not in data:
        if len(data) > 65_536:
            raise SingBoxError("ответ тестового URL содержит слишком большие заголовки")
        chunk = sock.recv(4096)
        if not chunk:
            raise SingBoxError("тестовый сервер закрыл соединение до HTTP-ответа")
        data.extend(chunk)
    header_bytes, body = bytes(data).split(b"\r\n\r\n", 1)
    first_line = header_bytes.split(b"\r\n", 1)[0]
    try:
        status = int(first_line.split(b" ", 2)[1])
    except (IndexError, ValueError) as error:
        raise SingBoxError("тестовый сервер вернул некорректный HTTP-ответ") from error
    return status, body


def _https_get(
    local_port: int,
    url: str,
    timeout: float,
    *,
    max_body_bytes: int = 0,
) -> tuple[int, int, float]:
    return _https_request(
        local_port,
        url,
        timeout,
        method="GET",
        max_body_bytes=max_body_bytes,
    )


def _https_request(
    local_port: int,
    url: str,
    timeout: float,
    *,
    method: str,
    max_body_bytes: int = 0,
) -> tuple[int, int, float]:
    method = method.upper()
    if method not in {"GET", "HEAD"}:
        raise ValueError("method must be GET or HEAD")
    host, port, path, host_header = _parse_https_url(url)
    started = time.perf_counter()
    raw = _socks_connect(local_port, host, port, timeout)
    with (
        raw,
        ssl.create_default_context().wrap_socket(
            raw, server_hostname=host
        ) as tls_socket,
    ):
        tls_socket.settimeout(timeout)
        request = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "User-Agent: VPN-Audit/0.3\r\n"
            "Accept: */*\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", errors="strict")
        tls_socket.sendall(request)
        status, initial_body = _read_http_headers(tls_socket)
        received = 0 if method == "HEAD" else len(initial_body)
        if method == "GET" and max_body_bytes:
            received = min(received, max_body_bytes)
            while received < max_body_bytes:
                chunk = tls_socket.recv(min(64 * 1024, max_body_bytes - received))
                if not chunk:
                    break
                received += len(chunk)
        elapsed = max(time.perf_counter() - started, 0.001)
        return status, received, elapsed


def _direct_tls_probe(
    host: str, port: int, timeout: float
) -> tuple[bool, float | None]:
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host):
                return True, (time.perf_counter() - started) * 1000.0
    except (OSError, ssl.SSLError, SingBoxError):
        return False, None


def audit_tunnel(
    node: Node,
    *,
    binary: str | Path | None = None,
    test_url: str = DEFAULT_TUNNEL_URL,
    timeout: float = 10.0,
) -> TunnelAudit:
    """Authenticate through sing-box, fetch HTTPS over the tunnel, and compare direct SNI TLS."""

    if not 0.5 <= timeout <= 60:
        raise ValueError("timeout must be between 0.5 and 60 seconds")
    host, port, _path, _host_header = _parse_https_url(test_url)
    with _sing_box_session(node, binary) as local_port:
        try:
            status, _received, elapsed = _https_get(local_port, test_url, timeout)
        except (OSError, ssl.SSLError, SingBoxError) as error:
            return TunnelAudit(
                success=False,
                target=host,
                http_status=None,
                tunnel_ms=None,
                direct_tls_ok=None,
                direct_tls_ms=None,
                message=_safe_probe_error(error),
            )
        direct_ok, direct_ms = _direct_tls_probe(host, port, timeout)

    if direct_ok:
        message = (
            f"VPN-авторизация и HTTPS через туннель прошли (HTTP {status}); "
            f"прямой TLS/SNI к {host} тоже проходит. Это не проверка реестра ТСПУ."
        )
    else:
        message = (
            f"HTTPS через туннель прошёл (HTTP {status}), прямой TLS/SNI к {host} не прошёл; "
            "возможна фильтрация или сетевой сбой — результат не доказывает блокировку ТСПУ."
        )
    return TunnelAudit(
        success=True,
        target=host,
        http_status=status,
        tunnel_ms=elapsed * 1000.0,
        direct_tls_ok=direct_ok,
        direct_tls_ms=direct_ms,
        message=message,
    )


def _safe_probe_error(error: BaseException) -> str:
    if isinstance(error, (TimeoutError, socket.timeout)):
        return "Истёк таймаут подключения или HTTPS-ответа через VPN."
    if isinstance(error, socket.gaierror):
        return "Не удалось разрешить имя VPN-узла или тестовой цели."
    if isinstance(error, ConnectionRefusedError):
        return "Удалённая сторона отказала в TCP-соединении."
    if isinstance(error, ssl.SSLCertVerificationError):
        return "TLS-сертификат тестового сайта не прошёл проверку."
    if isinstance(error, ssl.SSLError):
        return "TLS handshake через туннель не прошёл; это не диагноз ТСПУ."
    if isinstance(error, SingBoxError):
        return str(error)
    return "Не удалось получить HTTPS-ответ через VPN-туннель."


def ping_via_proxy(
    node: Node,
    *,
    binary: str | Path | None = None,
    test_url: str = DEFAULT_PING_URL,
    method: str = "GET",
    timeout: float = DEFAULT_PING_TIMEOUT,
    samples: int = 3,
) -> ProxyPingAudit:
    """Measure complete HTTPS request latency through one profile's VPN tunnel.

    Each sample opens a fresh target TCP/TLS connection through a loopback SOCKS
    inbound. The target hostname is sent to SOCKS as a domain; resolution is
    handled by sing-box/core configuration rather than by this app's TCP probe.
    The core's startup time is excluded; request timings include the SOCKS
    CONNECT, target TLS handshake, and first HTTP response headers.
    """

    method = method.upper()
    if method not in {"GET", "HEAD"}:
        raise ValueError("method must be GET or HEAD")
    if not 0.5 <= timeout <= 60:
        raise ValueError("timeout must be between 0.5 and 60 seconds")
    if not 1 <= samples <= 5:
        raise ValueError("samples must be between 1 and 5")
    if not node.core_outbound:
        raise UnsupportedProfile(
            "Для этого профиля не удалось безопасно собрать sing-box outbound."
        )

    host, _port, _path, _host_header = _parse_https_url(test_url)
    timings: list[float] = []
    statuses: list[int] = []
    failures: list[str] = []
    with _sing_box_session(node, binary) as local_port:
        for _ in range(samples):
            try:
                status, _received, elapsed = _https_request(
                    local_port,
                    test_url,
                    timeout,
                    method=method,
                )
            except (OSError, ssl.SSLError, SingBoxError) as error:
                failures.append(_safe_probe_error(error))
            else:
                if not 100 <= status <= 599:
                    failures.append("Тестовый сервер вернул некорректный HTTP-код.")
                    continue
                statuses.append(status)
                timings.append(elapsed * 1000.0)
    return ProxyPingAudit(
        target_host=host,
        method=method,
        samples_ms=tuple(timings),
        http_statuses=tuple(statuses),
        failures=tuple(failures),
    )


def speed_test(
    node: Node,
    *,
    binary: str | Path | None = None,
    speed_url: str = DEFAULT_SPEED_URL,
    max_bytes: int = DEFAULT_SPEED_BYTES,
    timeout: float = 20.0,
) -> SpeedResult:
    """Download a bounded sample through the VPN tunnel and estimate throughput."""

    if not 1_024 <= max_bytes <= 20 * 1024 * 1024:
        raise ValueError("max_bytes must be between 1 KiB and 20 MiB")
    with _sing_box_session(node, binary) as local_port:
        status, received, seconds = _https_get(
            local_port, speed_url, timeout, max_body_bytes=max_bytes
        )
    if status < 200 or status >= 400:
        raise SingBoxError(f"Тестовый speed URL вернул HTTP {status}.")
    if received <= 0:
        raise SingBoxError("speed URL не вернул данных для замера.")
    return SpeedResult(
        megabits_per_second=received * 8 / seconds / 1_000_000,
        bytes_received=received,
        seconds=seconds,
        http_status=status,
    )

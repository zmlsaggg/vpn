"""Command-line entry point; launching without flags opens the desktop window."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from .discovery import ScanReport, scan_profiles
from .models import ProbeMethod, ProbeResult, ProbeStatus
from .probe import (
    ProbeConfig,
    probe_nodes,
    probe_nodes_via_proxy,
    untested_results,
)
from .report import export_report
from .singbox import (
    DEFAULT_PING_TIMEOUT,
    DEFAULT_PING_URL,
    SingBoxError,
    audit_tunnel,
    find_sing_box,
    validate_https_url,
)

_STATUS_LABELS = {
    ProbeStatus.REACHABLE: "ОТВЕТ ЕСТЬ",
    ProbeStatus.SLOW: "МЕДЛЕННО/НЕСТАБИЛЬНО",
    ProbeStatus.NO_RESPONSE: "НЕТ ОТВЕТА",
    ProbeStatus.TARGET_ERROR: "HTTP 5XX ЦЕЛИ",
    ProbeStatus.UNSUPPORTED: "НЕ ПОДДЕРЖАН",
    ProbeStatus.NOT_TESTED: "НЕ ПРОВЕРЕН",
}
_METHOD_OPTIONS = {
    "proxy-get": ProbeMethod.PROXY_GET,
    "proxy-head": ProbeMethod.PROXY_HEAD,
    "tcp": ProbeMethod.TCP,
}
_METHOD_LABELS = {
    ProbeMethod.PROXY_GET: "VPN GET",
    ProbeMethod.PROXY_HEAD: "VPN HEAD",
    ProbeMethod.TCP: "TCP connect only",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vpn-audit",
        description=(
            "Локально находит VPN-профили и проверяет HTTPS-ответ через VPN-ядро "
            "(TCP connect доступен как отдельная диагностика)."
        ),
    )
    parser.add_argument(
        "--cli", action="store_true", help="показать результат в терминале"
    )
    parser.add_argument(
        "--scan-dir",
        action="append",
        default=[],
        metavar="PATH",
        help="добавить папку профилей (можно указать несколько раз)",
    )
    parser.add_argument(
        "--ping-method",
        choices=tuple(_METHOD_OPTIONS),
        default="proxy-get",
        help="proxy-get (по умолчанию), proxy-head или tcp (только порт)",
    )
    parser.add_argument(
        "--ping-url",
        "--tunnel-url",
        dest="ping_url",
        default=DEFAULT_PING_URL,
        help="HTTPS-цель для ping через прокси и TLS/SNI (по умолчанию Cloudflare 204)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="таймаут TCP connect в секундах (по умолчанию: 2)",
    )
    parser.add_argument(
        "--request-timeout",
        type=float,
        default=DEFAULT_PING_TIMEOUT,
        help="таймаут каждого VPN HTTP-запроса в секундах (по умолчанию: 7)",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=3,
        help="число попыток (1–5 для VPN ping, 1–10 для TCP; по умолчанию: 3)",
    )
    parser.add_argument(
        "--no-probe",
        action="store_true",
        help="только разобрать файлы, не открывая сетевые соединения",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        metavar="FILE",
        help="сохранить JSON (расширение .json) или CSV-отчёт",
    )
    parser.add_argument(
        "--tunnel-check",
        action="store_true",
        help="дополнительно сравнить HTTPS через VPN с прямым TLS/SNI",
    )
    parser.add_argument(
        "--sing-box",
        type=Path,
        metavar="PATH",
        help="путь к sing-box; иначе используется PATH или SING_BOX_PATH",
    )
    parser.add_argument("--version", action="version", version="vpn-audit 0.3.0")
    return parser


def _truncate(value: str, width: int) -> str:
    value = " ".join(value.split())
    if len(value) <= width:
        return value
    return value[: max(1, width - 1)] + "…"


def _print_table(results: tuple[ProbeResult, ...]) -> None:
    headers = (
        "СТАТУС",
        "МЕТОД",
        "ПРОФИЛЬ",
        "КЛИЕНТ",
        "ТИП",
        "АДРЕС",
        "МЕДИАНА",
        "РАЗБРОС",
    )
    widths = (22, 13, 22, 16, 10, 32, 11, 10)
    row_format = "  ".join("{:<" + str(width) + "}" for width in widths)
    print(row_format.format(*headers))
    print("  ".join("─" * width for width in widths))
    for result in results:
        latency = (
            f"{result.latency_ms:.0f} ms" if result.latency_ms is not None else "—"
        )
        jitter = f"{result.jitter_ms:.0f} ms" if result.jitter_ms is not None else "—"
        clients = ", ".join(result.node.clients) or "—"
        row = (
            _STATUS_LABELS[result.status],
            _truncate(_METHOD_LABELS[result.method], widths[1]),
            _truncate(result.node.name, widths[2]),
            _truncate(clients, widths[3]),
            result.node.protocol,
            _truncate(result.node.endpoint, widths[5]),
            latency,
            jitter,
        )
        print(row_format.format(*row))
        if result.message:
            print(f"    {_truncate(result.message, 150)}")


def _summary(scan: ScanReport, results: tuple[ProbeResult, ...]) -> str:
    counts = Counter(result.status for result in results)
    method = results[0].method if results else ProbeMethod.PROXY_GET
    if method is ProbeMethod.TCP:
        result_summary = (
            f"TCP connect ответы: {counts[ProbeStatus.REACHABLE]} | "
            f"медленно: {counts[ProbeStatus.SLOW]} | "
            f"нет ответа: {counts[ProbeStatus.NO_RESPONSE]}"
        )
    else:
        result_summary = (
            f"{_METHOD_LABELS[method]} ответы: {counts[ProbeStatus.REACHABLE]} | "
            f"медленно/нестабильно: {counts[ProbeStatus.SLOW]} | "
            f"без HTTP-ответа: {counts[ProbeStatus.NO_RESPONSE]} | "
            f"ошибка тестовой цели: {counts[ProbeStatus.TARGET_ERROR]}"
        )
    return (
        f"Найдено клиентов: {len(scan.clients)} ({', '.join(scan.clients) or 'нет'}) | "
        f"файлов: {scan.files_scanned} | профилей: {scan.profiles_found} | "
        f"уникальных профилей: {len(scan.nodes)} | {result_summary} | "
        f"не проверено/не поддержано: "
        f"{counts[ProbeStatus.NOT_TESTED] + counts[ProbeStatus.UNSUPPORTED]}"
    )


def run_cli(args: argparse.Namespace) -> int:
    if not 0.1 <= args.timeout <= 15:
        print("Ошибка: --timeout должен быть от 0.1 до 15 секунд.", file=sys.stderr)
        return 2
    if not 0.5 <= args.request_timeout <= 60:
        print(
            "Ошибка: --request-timeout должен быть от 0.5 до 60 секунд.",
            file=sys.stderr,
        )
        return 2
    method = _METHOD_OPTIONS[args.ping_method]
    max_samples = 10 if method is ProbeMethod.TCP else 5
    if not 1 <= args.samples <= max_samples:
        print(
            f"Ошибка: --samples должен быть от 1 до {max_samples} для выбранного метода.",
            file=sys.stderr,
        )
        return 2
    if args.no_probe and args.tunnel_check:
        print("Ошибка: --no-probe несовместим с --tunnel-check.", file=sys.stderr)
        return 2
    if not args.no_probe and method is not ProbeMethod.TCP:
        try:
            validate_https_url(args.ping_url)
        except SingBoxError as error:
            print(f"Ошибка: {error}", file=sys.stderr)
            return 2

    scan = scan_profiles(extra_dirs=args.scan_dir)
    config = ProbeConfig(
        timeout_seconds=args.timeout,
        samples=args.samples if method is ProbeMethod.TCP else min(args.samples, 5),
    )
    if args.no_probe:
        results = untested_results(scan.nodes, method=method)
    elif method is ProbeMethod.TCP:
        results = probe_nodes(scan.nodes, config)
    else:
        results = probe_nodes_via_proxy(
            scan.nodes,
            binary=find_sing_box(args.sing_box),
            test_url=args.ping_url,
            method=method,
            timeout=args.request_timeout,
            config=config,
            workers=8,
        )

    print("VPN Audit — локальная проверка профилей")
    print(_summary(scan, results))
    if results:
        _print_table(results)
    else:
        print(
            "Профили не найдены. Откройте VPN-клиент хотя бы один раз или укажите "
            "папку профилей через --scan-dir."
        )
    for warning in scan.warnings:
        print(f"Предупреждение: {warning}")
    if args.tunnel_check:
        print("\nСравнение HTTPS через VPN и прямого TLS/SNI:")
        binary = find_sing_box(args.sing_box)
        if not binary:
            print("sing-box не найден; укажите --sing-box PATH или SING_BOX_PATH.")
        else:
            for node in scan.nodes:
                label = f"{node.name} ({node.endpoint})"
                if not node.core_outbound:
                    print(f"{label}: формат пока не поддержан для core-проверки.")
                    continue
                try:
                    tunnel = audit_tunnel(
                        node,
                        binary=binary,
                        test_url=args.ping_url,
                        timeout=args.request_timeout,
                    )
                    state = "OK" if tunnel.success else "FAIL"
                    latency = (
                        f", {tunnel.tunnel_ms:.0f} ms"
                        if tunnel.tunnel_ms is not None
                        else ""
                    )
                    print(f"{label}: {state}{latency}; {tunnel.message}")
                except SingBoxError as error:
                    print(f"{label}: не проверен; {error}")
    elif method is ProbeMethod.TCP:
        print(
            "Важно: TCP connect проверяет только порт и системный DNS; "
            "он не проверяет авторизацию или трафик через VPN."
        )
    else:
        print(
            "Важно: HTTP-ответ через VPN проверяет путь к одной тестовой цели. "
            "Отсутствие ответа не доказывает, что узел выключен или заблокирован."
        )

    if args.json_out:
        try:
            destination = export_report(args.json_out, results, scan)
            print(f"Отчёт сохранён: {destination}")
        except OSError as error:
            print(f"Не удалось сохранить отчёт: {error}", file=sys.stderr)
            return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(raw_argv)
    wants_cli = bool(
        args.cli
        or args.scan_dir
        or args.no_probe
        or args.json_out
        or args.tunnel_check
        or args.sing_box
        or "--ping-method" in raw_argv
        or "--ping-url" in raw_argv
        or "--tunnel-url" in raw_argv
        or "--request-timeout" in raw_argv
        or "--timeout" in raw_argv
        or "--samples" in raw_argv
    )
    if wants_cli:
        return run_cli(args)

    try:
        from .gui import run_gui

        run_gui()
        return 0
    except ImportError as error:
        print(
            f"Не удалось запустить GUI ({error}). Установите Python с Tkinter или "
            "запустите приложение с флагом --cli.",
            file=sys.stderr,
        )
        return run_cli(args)


if __name__ == "__main__":
    raise SystemExit(main())

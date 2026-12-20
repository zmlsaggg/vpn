"""Command-line entry point; launching without flags opens the desktop window."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from .discovery import ScanReport, scan_profiles
from .models import ProbeResult, ProbeStatus
from .probe import ProbeConfig, probe_nodes, untested_results
from .report import export_report
from .singbox import (
    SingBoxError,
    audit_tunnel,
    find_sing_box,
)

_STATUS_LABELS = {
    ProbeStatus.REACHABLE: "TCP ДОСТУПЕН",
    ProbeStatus.SLOW: "TCP ЛАГИ",
    ProbeStatus.DEAD: "TCP НЕ ОТВЕЧАЕТ",
    ProbeStatus.UNSUPPORTED: "НУЖЕН UDP/CORE",
    ProbeStatus.NOT_TESTED: "НЕ ПРОВЕРЕН",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vpn-audit",
        description="Локально находит VPN-профили и проверяет доступность TCP-портов узлов.",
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
        "--timeout",
        type=float,
        default=2.0,
        help="таймаут одного TCP-подключения в секундах (по умолчанию: 2)",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=3,
        help="число TCP-проверок каждого узла, от 1 до 10 (по умолчанию: 3)",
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
        help="дополнительно проверить авторизацию и HTTPS через sing-box",
    )
    parser.add_argument(
        "--tunnel-url",
        default="https://example.com/",
        help="HTTPS-цель для проверки туннеля/SNI (по умолчанию example.com)",
    )
    parser.add_argument(
        "--sing-box",
        type=Path,
        metavar="PATH",
        help="путь к sing-box; иначе используется PATH или SING_BOX_PATH",
    )
    parser.add_argument("--version", action="version", version="vpn-audit 0.2.0")
    return parser


def _truncate(value: str, width: int) -> str:
    value = " ".join(value.split())
    if len(value) <= width:
        return value
    return value[: max(1, width - 1)] + "…"


def _print_table(results: tuple[ProbeResult, ...]) -> None:
    headers = ("СТАТУС", "ПРОФИЛЬ", "КЛИЕНТ", "ТИП", "АДРЕС", "PING", "ДЖИТТЕР")
    widths = (16, 26, 18, 10, 34, 10, 10)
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
            _truncate(result.node.name, widths[1]),
            _truncate(clients, widths[2]),
            result.node.protocol,
            _truncate(result.node.endpoint, widths[4]),
            latency,
            jitter,
        )
        print(row_format.format(*row))
        if result.message:
            print(f"    {_truncate(result.message, 116)}")


def _summary(scan: ScanReport, results: tuple[ProbeResult, ...]) -> str:
    counts = Counter(result.status for result in results)
    return (
        f"Найдено клиентов: {len(scan.clients)} ({', '.join(scan.clients) or 'нет'}) | "
        f"файлов: {scan.files_scanned} | профилей: {scan.profiles_found} | "
        f"уникальных endpoint'ов: {len(scan.nodes)} | "
        f"TCP доступно: {counts[ProbeStatus.REACHABLE]} | "
        f"TCP лаги: {counts[ProbeStatus.SLOW]} | "
        f"TCP не отвечает: {counts[ProbeStatus.DEAD]} | "
        f"нужен UDP/core: {counts[ProbeStatus.UNSUPPORTED]} | "
        f"без проверки: {counts[ProbeStatus.NOT_TESTED]}"
    )


def run_cli(args: argparse.Namespace) -> int:
    if not 0.1 <= args.timeout <= 15:
        print("Ошибка: --timeout должен быть от 0.1 до 15 секунд.", file=sys.stderr)
        return 2
    if not 1 <= args.samples <= 10:
        print("Ошибка: --samples должен быть от 1 до 10.", file=sys.stderr)
        return 2
    if args.no_probe and args.tunnel_check:
        print("Ошибка: --no-probe несовместим с --tunnel-check.", file=sys.stderr)
        return 2

    scan = scan_profiles(extra_dirs=args.scan_dir)
    if args.no_probe:
        results = untested_results(scan.nodes)
    else:
        results = probe_nodes(
            scan.nodes,
            ProbeConfig(timeout_seconds=args.timeout, samples=args.samples),
        )

    print("VPN Audit — локальный сканер профилей")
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
        print("\nПроверка VPN-авторизации и HTTPS через sing-box:")
        binary = find_sing_box(args.sing_box)
        if not binary:
            print("sing-box не найден; используйте --sing-box PATH или SING_BOX_PATH.")
        else:
            for node in scan.nodes:
                label = f"{node.name} ({node.endpoint})"
                if not node.core_outbound:
                    print(
                        f"{label}: формат профиля пока не поддержан для core-проверки."
                    )
                    continue
                try:
                    tunnel = audit_tunnel(
                        node,
                        binary=binary,
                        test_url=args.tunnel_url,
                        timeout=max(5.0, args.timeout),
                    )
                    state = "OK" if tunnel.success else "FAIL"
                    latency = (
                        f", {tunnel.tunnel_ms:.0f} ms"
                        if tunnel.tunnel_ms is not None
                        else ""
                    )
                    print(f"{label}: {state}{latency}; {tunnel.message}")
                except SingBoxError as error:
                    print(f"{label}: FAIL; {error}")
    else:
        print(
            "Важно: TCP-проверка не проверяет авторизацию или трафик через туннель. "
            "Для этого используйте --tunnel-check с установленным sing-box."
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
        or "--tunnel-url" in raw_argv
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

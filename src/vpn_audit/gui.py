"""Tkinter desktop front-end. Tk is imported only when the GUI is requested."""

from __future__ import annotations

import threading
from pathlib import Path

from .discovery import ScanReport, scan_profiles
from .models import Node, ProbeMethod, ProbeResult, ProbeStatus
from .probe import ProbeConfig, probe_nodes, probe_nodes_via_proxy
from .report import export_report
from .singbox import (
    DEFAULT_PING_TIMEOUT,
    DEFAULT_PING_URL,
    DEFAULT_SPEED_BYTES,
    SingBoxError,
    SpeedResult,
    TunnelAudit,
    audit_tunnel,
    find_sing_box,
    speed_test,
    validate_https_url,
)

_METHOD_OPTIONS = {
    "VPN GET (рекомендуется)": ProbeMethod.PROXY_GET,
    "VPN HEAD": ProbeMethod.PROXY_HEAD,
    "TCP connect — только порт": ProbeMethod.TCP,
}
_METHOD_LABELS = {
    ProbeMethod.PROXY_GET: "через VPN GET",
    ProbeMethod.PROXY_HEAD: "через VPN HEAD",
    ProbeMethod.TCP: "TCP connect (только порт)",
}


def _display_status(result: ProbeResult) -> tuple[str, str]:
    if result.status is ProbeStatus.TARGET_ERROR:
        return "🟠 HTTP ошибка цели", "slow"
    if result.method is ProbeMethod.TCP:
        return {
            ProbeStatus.REACHABLE: ("🟢 TCP порт открыт", "reachable"),
            ProbeStatus.SLOW: ("🟡 TCP задержка", "slow"),
            ProbeStatus.NO_RESPONSE: ("🔴 TCP connect не прошёл", "no_response"),
            ProbeStatus.UNSUPPORTED: ("⚪ TCP не применим", "unsupported"),
            ProbeStatus.NOT_TESTED: ("⚪ Не проверен", "unsupported"),
        }[result.status]
    return {
        ProbeStatus.REACHABLE: ("🟢 Ответ через VPN", "reachable"),
        ProbeStatus.SLOW: ("🟡 VPN ответ медленно/нестабильно", "slow"),
        ProbeStatus.NO_RESPONSE: ("🔴 Нет HTTP-ответа через VPN", "no_response"),
        ProbeStatus.UNSUPPORTED: ("⚪ Профиль/core не поддержан", "unsupported"),
        ProbeStatus.NOT_TESTED: ("⚪ VPN-проверка не выполнена", "unsupported"),
    }[result.status]


def run_gui() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    class AuditWindow:
        def __init__(self, root: tk.Tk) -> None:
            self.root = root
            self.root.title("VPN Audit — проверка локальных профилей")
            self.root.geometry("1180x720")
            self.root.minsize(900, 540)
            self.root.protocol("WM_DELETE_WINDOW", self.close)

            self.scan: ScanReport | None = None
            self.results: tuple[ProbeResult, ...] = ()
            self.visible_results: list[ProbeResult] = []
            self.tunnel_results: dict[str, TunnelAudit] = {}
            self.speed_results: dict[str, SpeedResult] = {}
            self.probe_method = ProbeMethod.PROXY_GET
            self.busy = False
            self.core_busy = False
            self.sing_box_binary: Path | None = None
            self.core_buttons: list[ttk.Button] = []
            self.closing = False

            self._build()
            self.root.after(150, self.start_scan)

        def _build(self) -> None:
            container = ttk.Frame(self.root, padding=(16, 14))
            container.pack(fill="both", expand=True)

            heading = ttk.Frame(container)
            heading.pack(fill="x")
            ttk.Label(
                heading,
                text="VPN Audit",
                font=("Segoe UI", 20, "bold"),
            ).pack(side="left")
            ttk.Label(
                heading,
                text="Проверка HTTP-ответа через VPN-профили и TCP-диагностика",
                font=("Segoe UI", 10),
            ).pack(side="left", padx=(14, 0), pady=(8, 0))

            controls = ttk.Frame(container)
            controls.pack(fill="x", pady=(14, 8))
            self.search = tk.StringVar()
            search_box = ttk.Entry(controls, textvariable=self.search, width=34)
            search_box.pack(side="left", padx=(0, 8))
            search_box.insert(0, "")
            self.search.trace_add("write", lambda *_: self.render_rows())
            ttk.Label(controls, text="Фильтр по имени, клиенту или адресу").pack(
                side="left", padx=(0, 16)
            )
            self.scan_button = ttk.Button(
                controls, text="Пересканировать", command=self.start_scan
            )
            self.scan_button.pack(side="right", padx=(8, 0))
            ttk.Button(controls, text="Экспорт отчёта", command=self.export).pack(
                side="right", padx=(8, 0)
            )
            ttk.Button(
                controls, text="Скопировать адрес", command=self.copy_selected
            ).pack(side="right")

            core_controls = ttk.Frame(container)
            core_controls.pack(fill="x", pady=(0, 8))
            ttk.Label(core_controls, text="Метод ping:").pack(side="left")
            self.probe_method_var = tk.StringVar(value="VPN GET (рекомендуется)")
            self.probe_method_combo = ttk.Combobox(
                core_controls,
                textvariable=self.probe_method_var,
                values=tuple(_METHOD_OPTIONS),
                state="readonly",
                width=25,
            )
            self.probe_method_combo.pack(side="left", padx=(6, 12))
            ttk.Label(core_controls, text="HTTPS цель:").pack(side="left")
            self.test_url_var = tk.StringVar(value=DEFAULT_PING_URL)
            ttk.Entry(core_controls, textvariable=self.test_url_var, width=36).pack(
                side="left", padx=(6, 12)
            )
            self.tunnel_button = ttk.Button(
                core_controls,
                text="Проверить туннель",
                command=self.audit_selected,
            )
            self.tunnel_button.pack(side="left", padx=(0, 8))
            self.speed_button = ttk.Button(
                core_controls,
                text="Скорость (5 MiB)",
                command=self.speed_selected,
            )
            self.speed_button.pack(side="left")
            self.core_buttons = [self.tunnel_button, self.speed_button]

            self.summary_var = tk.StringVar(value="Подготовка к поиску профилей…")
            ttk.Label(container, textvariable=self.summary_var).pack(
                fill="x", pady=(0, 7)
            )

            table_frame = ttk.Frame(container)
            table_frame.pack(fill="both", expand=True)
            columns = (
                "status",
                "name",
                "client",
                "protocol",
                "endpoint",
                "latency",
                "jitter",
                "message",
            )
            self.table = ttk.Treeview(
                table_frame,
                columns=columns,
                show="headings",
                selectmode="browse",
            )
            headings = {
                "status": ("Статус", 145),
                "name": ("Профиль", 190),
                "client": ("Клиент", 145),
                "protocol": ("Протокол", 90),
                "endpoint": ("Адрес", 185),
                "latency": ("Задержка", 85),
                "jitter": ("Джиттер", 85),
                "message": ("Что проверено", 280),
            }
            for key, (label, width) in headings.items():
                self.table.heading(key, text=label)
                self.table.column(key, width=width, minwidth=65, anchor="w")
            self.table.column("latency", anchor="center", stretch=False)
            self.table.column("jitter", anchor="center", stretch=False)
            self.table.tag_configure("reachable", foreground="#167a3e")
            self.table.tag_configure("slow", foreground="#9a6500")
            self.table.tag_configure("no_response", foreground="#b42318")
            self.table.tag_configure("unsupported", foreground="#606770")
            self.table.bind("<Double-1>", lambda _event: self.copy_selected())

            vertical = ttk.Scrollbar(
                table_frame, orient="vertical", command=self.table.yview
            )
            horizontal = ttk.Scrollbar(
                table_frame, orient="horizontal", command=self.table.xview
            )
            self.table.configure(
                yscrollcommand=vertical.set, xscrollcommand=horizontal.set
            )
            self.table.grid(row=0, column=0, sticky="nsew")
            vertical.grid(row=0, column=1, sticky="ns")
            horizontal.grid(row=1, column=0, sticky="ew")
            table_frame.rowconfigure(0, weight=1)
            table_frame.columnconfigure(0, weight=1)

            progress_row = ttk.Frame(container)
            progress_row.pack(fill="x", pady=(9, 3))
            self.progress = ttk.Progressbar(
                progress_row, mode="indeterminate", length=250
            )
            self.progress.pack(side="right", padx=(8, 0))
            self.phase_var = tk.StringVar(value="")
            ttk.Label(progress_row, textvariable=self.phase_var).pack(side="left")

            ttk.Separator(container).pack(fill="x", pady=(9, 7))
            ttk.Label(
                container,
                text=(
                    "По умолчанию ping имитирует режим Happ «через прокси GET»: sing-box отправляет HTTPS-запрос "
                    "через каждый поддерживаемый профиль. Можно выбрать HEAD или TCP connect (только порт). "
                    "Нет ответа на одной тестовой цели не доказывает, что узел мёртв; HTTP 4xx тоже означает, "
                    "что маршрут ответил. ICMP-проверка не выполняется. TLS/SNI-анализ — отдельный индикатор, "
                    "не доказательство блокировки ТСПУ. Скорость — отдельная загрузка до 5 MiB."
                ),
                wraplength=1120,
                justify="left",
            ).pack(fill="x")

        def _schedule(self, callback, *args) -> None:
            if self.closing:
                return
            try:
                self.root.after(0, callback, *args)
            except tk.TclError:
                self.closing = True

        def _selected_probe_method(self) -> ProbeMethod:
            return _METHOD_OPTIONS.get(
                self.probe_method_var.get(), ProbeMethod.PROXY_GET
            )

        def start_scan(self) -> None:
            if self.busy or self.core_busy:
                return
            method = self._selected_probe_method()
            target_url = self.test_url_var.get().strip()
            binary: Path | None = None
            if method is not ProbeMethod.TCP:
                try:
                    validate_https_url(target_url)
                except SingBoxError as error:
                    messagebox.showerror("Некорректная HTTPS-цель", str(error))
                    return
                binary = find_sing_box(self.sing_box_binary)
                if not binary and messagebox.askyesno(
                    "Нужен sing-box",
                    "Ping через VPN требует установленный sing-box. "
                    "Выбрать его сейчас? Если пропустить, результаты останутся "
                    "непроверенными; можно переключиться на TCP connect.",
                ):
                    binary = self._get_sing_box()
                if binary:
                    self.sing_box_binary = binary

            self.probe_method = method
            self.busy = True
            self.tunnel_results.clear()
            self.speed_results.clear()
            self.scan_button.configure(state="disabled")
            self.probe_method_combo.configure(state="disabled")
            for button in self.core_buttons:
                button.configure(state="disabled")
            self.summary_var.set("Ищу локальные конфиги VPN-клиентов…")
            self.phase_var.set(
                "Чтение профилей; содержимое остаётся на этом компьютере"
            )
            self.progress.configure(mode="indeterminate")
            self.progress.start(12)
            for item in self.table.get_children():
                self.table.delete(item)

            threading.Thread(
                target=self._scan_worker,
                args=(method, binary, target_url),
                daemon=True,
                name="profile-scan-and-ping",
            ).start()

        def _scan_worker(
            self, method: ProbeMethod, binary: Path | None, target_url: str
        ) -> None:
            try:
                scan = scan_profiles()
                self._schedule(self._begin_probe, scan, method)
                config = ProbeConfig()
                progress = lambda done, total, _result: self._schedule(
                    self._update_progress, done, total, method
                )
                if method is ProbeMethod.TCP:
                    results = probe_nodes(scan.nodes, config, progress=progress)
                else:
                    results = probe_nodes_via_proxy(
                        scan.nodes,
                        binary=binary,
                        test_url=target_url,
                        method=method,
                        timeout=DEFAULT_PING_TIMEOUT,
                        config=config,
                        workers=8,
                        progress=progress,
                    )
                self._schedule(self._finish, scan, results, method, None)
            except Exception as error:  # noqa: BLE001 - surface worker failures in the UI
                self._schedule(self._finish, None, (), method, str(error))

        def _begin_probe(self, scan: ScanReport, method: ProbeMethod) -> None:
            self.progress.stop()
            if scan.nodes:
                self.progress.configure(
                    mode="determinate", maximum=len(scan.nodes), value=0
                )
                self.phase_var.set(
                    f"Проверяю {_METHOD_LABELS[method]}: 0 из {len(scan.nodes)}"
                )
            else:
                self.progress.configure(value=0)
                self.phase_var.set("Профили для сетевой проверки не найдены")

        def _update_progress(self, done: int, total: int, method: ProbeMethod) -> None:
            self.progress.configure(
                mode="determinate", maximum=max(1, total), value=done
            )
            self.phase_var.set(f"Проверяю {_METHOD_LABELS[method]}: {done} из {total}")

        def _finish(
            self,
            scan: ScanReport | None,
            results: tuple[ProbeResult, ...],
            method: ProbeMethod,
            error: str | None,
        ) -> None:
            self.progress.stop()
            self.progress.configure(value=0)
            self.busy = False
            self.scan_button.configure(state="normal")
            self.probe_method_combo.configure(state="readonly")
            for button in self.core_buttons:
                button.configure(state="normal")
            if error:
                self.summary_var.set(f"Ошибка сканирования: {error}")
                self.phase_var.set(
                    "Проверьте, что приложение запущено без ограничений доступа"
                )
                return

            self.scan = scan
            self.results = results
            clients = ", ".join(scan.clients) if scan and scan.clients else "не найдены"
            files = scan.files_scanned if scan else 0
            profiles = scan.profiles_found if scan else 0
            unique = len(scan.nodes) if scan else 0
            counts = {status: 0 for status in ProbeStatus}
            for result in results:
                counts[result.status] += 1
            if method is ProbeMethod.TCP:
                method_summary = (
                    f"TCP connect только: ответило {counts[ProbeStatus.REACHABLE]}  |  "
                    f"медленно/нестабильно: {counts[ProbeStatus.SLOW]}  |  "
                    f"без TCP-ответа: {counts[ProbeStatus.NO_RESPONSE]}"
                )
            else:
                method_summary = (
                    f"{_METHOD_LABELS[method]}: ответило {counts[ProbeStatus.REACHABLE]}  |  "
                    f"медленно/нестабильно: {counts[ProbeStatus.SLOW]}  |  "
                    f"нет HTTP-ответа: {counts[ProbeStatus.NO_RESPONSE]}  |  "
                    f"HTTP 5xx цели: {counts[ProbeStatus.TARGET_ERROR]}  |  "
                    f"не проверено: {counts[ProbeStatus.UNSUPPORTED] + counts[ProbeStatus.NOT_TESTED]}"
                )
            self.summary_var.set(
                f"Клиенты: {clients}  |  Файлов: {files}  |  Профилей: {profiles}  |  "
                f"Уникальных профилей: {unique}  |  {method_summary}"
            )
            warning = "  ".join(scan.warnings) if scan and scan.warnings else ""
            self.phase_var.set(
                warning or "Двойной клик или кнопка копирует только адрес host:port."
            )
            self.render_rows()

        def render_rows(self) -> None:
            if not hasattr(self, "table"):
                return
            query = self.search.get().strip().casefold()
            for item in self.table.get_children():
                self.table.delete(item)
            self.visible_results = []
            for result in self.results:
                clients = ", ".join(result.node.clients) or "—"
                searchable = (
                    f"{result.node.name} {clients} {result.node.protocol} {result.node.endpoint}"
                ).casefold()
                if query and query not in searchable:
                    continue
                core_result = self.tunnel_results.get(self._node_key(result.node))
                if core_result:
                    status, tag = (
                        ("🟢 VPN-туннель OK", "reachable")
                        if core_result.success
                        else ("🔴 VPN-туннель FAIL", "no_response")
                    )
                    latency_value = core_result.tunnel_ms
                    detail = core_result.message
                else:
                    status, tag = _display_status(result)
                    latency_value = result.latency_ms
                    detail = result.message
                speed_result = self.speed_results.get(self._node_key(result.node))
                if speed_result:
                    detail = f"{detail} | speed {speed_result.megabits_per_second:.1f} Mbit/s"
                latency = (
                    f"{latency_value:.0f} ms" if latency_value is not None else "—"
                )
                jitter = (
                    f"{result.jitter_ms:.0f} ms"
                    if result.jitter_ms is not None and not core_result
                    else "—"
                )
                index = len(self.visible_results)
                self.visible_results.append(result)
                self.table.insert(
                    "",
                    "end",
                    iid=str(index),
                    values=(
                        status,
                        result.node.name,
                        clients,
                        result.node.protocol,
                        result.node.endpoint,
                        latency,
                        jitter,
                        detail,
                    ),
                    tags=(tag,),
                )

        def _node_key(self, node: Node) -> str:
            return f"{node.protocol}|{node.host}|{node.port}|{node.core_profile_key}"

        def _selected_result(self) -> ProbeResult | None:
            selection = self.table.selection()
            if not selection:
                self.phase_var.set("Сначала выберите профиль в таблице.")
                return None
            try:
                return self.visible_results[int(selection[0])]
            except (ValueError, IndexError):
                return None

        def _get_sing_box(self) -> Path | None:
            if self.sing_box_binary and self.sing_box_binary.is_file():
                return self.sing_box_binary
            located = find_sing_box()
            if located:
                self.sing_box_binary = located
                return located
            selected = filedialog.askopenfilename(
                title="Выберите бинарник sing-box",
                filetypes=(("sing-box", "sing-box.exe"), ("Все файлы", "*.*")),
            )
            if not selected:
                return None
            self.sing_box_binary = find_sing_box(selected)
            if not self.sing_box_binary:
                messagebox.showerror(
                    "sing-box не найден", "Выбранный файл не существует."
                )
            return self.sing_box_binary

        def _begin_core_operation(self, title: str) -> None:
            self.core_busy = True
            self.scan_button.configure(state="disabled")
            for button in self.core_buttons:
                button.configure(state="disabled")
            self.progress.configure(mode="indeterminate")
            self.progress.start(12)
            self.phase_var.set(title)

        def audit_selected(self) -> None:
            if self.busy or self.core_busy:
                return
            result = self._selected_result()
            if result is None:
                return
            if not result.node.core_outbound:
                messagebox.showwarning(
                    "Формат пока не поддержан",
                    "Для этого профиля не удалось безопасно собрать конфиг sing-box. "
                    "TCP-проверка остаётся доступна.",
                )
                return
            binary = self._get_sing_box()
            if not binary:
                return
            url = self.test_url_var.get().strip()
            self._begin_core_operation(
                "Проверяю авторизацию, HTTPS-туннель и прямой TLS/SNI…"
            )
            threading.Thread(
                target=self._audit_worker,
                args=(result, binary, url),
                daemon=False,
                name="tunnel-audit",
            ).start()

        def _audit_worker(self, probe: ProbeResult, binary: Path, url: str) -> None:
            try:
                audit = audit_tunnel(
                    probe.node,
                    binary=binary,
                    test_url=url,
                    timeout=10.0,
                )
                self._schedule(self._finish_core, probe.node, audit, None)
            except (SingBoxError, OSError, ValueError) as error:
                self._schedule(self._finish_core, probe.node, None, str(error))
            except Exception as error:  # noqa: BLE001 - avoid a silent background-thread crash
                self._schedule(self._finish_core, probe.node, None, str(error))

        def speed_selected(self) -> None:
            if self.busy or self.core_busy:
                return
            result = self._selected_result()
            if result is None:
                return
            if not result.node.core_outbound:
                messagebox.showwarning(
                    "Формат пока не поддержан",
                    "Для этого профиля не удалось безопасно собрать конфиг sing-box.",
                )
                return
            if not messagebox.askyesno(
                "Запустить замер скорости?",
                "Для выбранного профиля будет загружено до 5 MiB с speed.cloudflare.com "
                "через VPN-туннель. Загрузка не отправляет ваш файл или конфиг.",
            ):
                return
            binary = self._get_sing_box()
            if not binary:
                return
            self._begin_core_operation(
                "Загружаю ограниченный тестовый объём через VPN…"
            )
            threading.Thread(
                target=self._speed_worker,
                args=(result, binary),
                daemon=False,
                name="tunnel-speed-test",
            ).start()

        def _speed_worker(self, probe: ProbeResult, binary: Path) -> None:
            try:
                result = speed_test(
                    probe.node,
                    binary=binary,
                    max_bytes=DEFAULT_SPEED_BYTES,
                    timeout=20.0,
                )
                self._schedule(self._finish_core, probe.node, result, None)
            except (SingBoxError, OSError, ValueError) as error:
                self._schedule(self._finish_core, probe.node, None, str(error))
            except Exception as error:  # noqa: BLE001 - avoid a silent background-thread crash
                self._schedule(self._finish_core, probe.node, None, str(error))

        def _finish_core(
            self,
            node: Node,
            result: TunnelAudit | SpeedResult | None,
            error: str | None,
        ) -> None:
            self.progress.stop()
            self.progress.configure(value=0)
            self.core_busy = False
            self.scan_button.configure(state="normal")
            for button in self.core_buttons:
                button.configure(state="normal")
            if error:
                self.phase_var.set(
                    f"Core-проверка завершилась ошибкой для {node.name}."
                )
                messagebox.showerror("Core-проверка", error)
                return
            if isinstance(result, TunnelAudit):
                self.tunnel_results[self._node_key(node)] = result
                self.render_rows()
                title = (
                    "Туннель работает"
                    if result.success
                    else "Туннель не прошёл проверку"
                )
                message = result.message
                if result.tunnel_ms is not None:
                    message += f"\nВремя HTTPS-ответа через туннель: {result.tunnel_ms:.0f} мс."
                if result.direct_tls_ms is not None:
                    message += f"\nПрямой TLS/SNI: {result.direct_tls_ms:.0f} мс."
                self.phase_var.set(f"{title}: {node.name}")
                (messagebox.showinfo if result.success else messagebox.showwarning)(
                    title, message
                )
            elif isinstance(result, SpeedResult):
                self.speed_results[self._node_key(node)] = result
                self.render_rows()
                title = f"Скорость через VPN: {result.megabits_per_second:.1f} Mbit/s"
                message = (
                    f"Получено: {result.bytes_received / (1024 * 1024):.2f} MiB\n"
                    f"Время: {result.seconds:.2f} с\n"
                    "Это короткий download-тест, не гарантия скорости 4K."
                )
                self.phase_var.set(f"{title} — {node.name}")
                messagebox.showinfo(title, message)

        def copy_selected(self) -> None:
            selection = self.table.selection()
            if not selection:
                self.phase_var.set("Сначала выберите строку.")
                return
            try:
                result = self.visible_results[int(selection[0])]
            except (ValueError, IndexError):
                return
            self.root.clipboard_clear()
            self.root.clipboard_append(result.node.endpoint)
            self.phase_var.set(
                f"Скопирован адрес {result.node.endpoint} (без ключей и паролей)."
            )

        def export(self) -> None:
            if not self.scan or not self.results:
                messagebox.showinfo(
                    "Нет данных", "Сначала дождитесь завершения сканирования."
                )
                return
            filename = filedialog.asksaveasfilename(
                title="Сохранить отчёт",
                defaultextension=".csv",
                filetypes=(("CSV", "*.csv"), ("JSON", "*.json")),
                initialfile="vpn-audit-report.csv",
            )
            if not filename:
                return
            try:
                destination = export_report(Path(filename), self.results, self.scan)
            except OSError as error:
                messagebox.showerror("Ошибка экспорта", str(error))
                return
            self.phase_var.set(f"Отчёт сохранён: {destination.name}")

        def close(self) -> None:
            self.closing = True
            self.root.destroy()

    root = tk.Tk()
    AuditWindow(root)
    root.mainloop()

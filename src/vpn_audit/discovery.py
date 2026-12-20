"""Best-effort, read-only discovery of common desktop VPN-client profiles."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .models import Node, merge_nodes
from .parsers import MAX_PROFILE_BYTES, parse_profile_file

MAX_FILES_PER_ROOT = 500
MAX_TOTAL_FILES = 2_000
MAX_DEPTH = 5
_ALLOWED_SUFFIXES = {
    ".json",
    ".yaml",
    ".yml",
    ".txt",
    ".conf",
    ".ini",
    ".toml",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".config",
}
_IGNORED_DIRS = {
    ".git",
    "cache",
    "code cache",
    "gpucache",
    "logs",
    "log",
    "temp",
    "tmp",
    "crashdumps",
    "node_modules",
}


@dataclass(frozen=True)
class ScanRoot:
    client: str
    path: Path


@dataclass(frozen=True)
class ScanReport:
    nodes: tuple[Node, ...]
    clients: tuple[str, ...]
    files_scanned: int
    profiles_found: int
    warnings: tuple[str, ...] = ()


# These are conventional per-user data directories, not a whole-disk search.
_APP_DIRS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Happ", ("Happ", "happ", "com.happ.happ")),
    ("v2rayN", ("v2rayN", "V2rayN", "v2rayn")),
    ("NekoRay", ("nekoray", "Nekoray", "NekoRay", "NekoBox")),
    ("Hiddify", ("Hiddify", "hiddify", "com.hiddify.hiddify")),
    (
        "Clash Verge",
        (
            "clash-verge",
            "clash-verge-rev",
            "Clash Verge",
            "Clash Verge Rev",
            "io.github.clash-verge-rev.clash-verge-rev",
        ),
    ),
    ("FlClash", ("FlClash", "flclash", "io.github.flclash", "com.follow.clash")),
    ("AmneziaVPN", ("AmneziaVPN", "Amnezia", "amnezia")),
)

_PROCESS_MARKERS: tuple[tuple[str, str], ...] = (
    ("happ", "Happ"),
    ("v2rayn", "v2rayN"),
    ("nekoray", "NekoRay"),
    ("nekobox", "NekoRay"),
    ("hiddify", "Hiddify"),
    ("clashverge", "Clash Verge"),
    ("flclash", "FlClash"),
    ("followclash", "FlClash"),
    ("amneziavpn", "AmneziaVPN"),
)


def _data_bases(home: Path) -> tuple[Path, ...]:
    if os.name == "nt":
        roaming = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
        return tuple(dict.fromkeys((roaming, local)))
    if sys_platform_is_macos():
        return (
            home / "Library" / "Application Support",
            home / ".config",
            home / ".local" / "share",
        )
    return (home / ".config", home / ".local" / "share")


def sys_platform_is_macos() -> bool:
    # Kept as a helper so tests can exercise discovery without changing module state.
    import sys

    return sys.platform == "darwin"


def _standard_roots() -> list[ScanRoot]:
    home = Path.home()
    bases = list(_data_bases(home))
    if os.name == "nt":
        bases.extend((home / "AppData" / "Roaming", home / "AppData" / "Local"))
    roots: list[ScanRoot] = []
    seen: set[tuple[str, str]] = set()
    for client, aliases in _APP_DIRS:
        for base in bases:
            for alias in aliases:
                path = base / alias
                try:
                    if not path.is_dir():
                        continue
                    identity = (client, str(path.resolve()).casefold())
                except OSError:
                    continue
                if identity not in seen:
                    seen.add(identity)
                    roots.append(ScanRoot(client, path))

    # Some Windows Store/MSIX builds keep profiles below LocalAppData\\Packages.
    if os.name == "nt":
        packages = (
            Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
            / "Packages"
        )
        try:
            package_dirs = packages.iterdir()
            for index, package_dir in enumerate(package_dirs):
                if index >= 1_000:
                    break
                client = _client_for_process(package_dir.name)
                if not client or not package_dir.is_dir():
                    continue
                for state_name in ("LocalState", "RoamingState", "LocalCache"):
                    state = package_dir / state_name
                    if state.is_dir():
                        roots.append(ScanRoot(client, state))
        except OSError:
            pass
    return roots


def _client_for_process(process_name: str) -> str | None:
    compact = re.sub(r"[^a-z0-9]", "", process_name.casefold())
    for marker, client in _PROCESS_MARKERS:
        if marker in compact:
            return client
    return None


def _portable_roots(warnings: list[str]) -> list[ScanRoot]:
    try:
        import psutil
    except ImportError:
        warnings.append(
            "Автопоиск запущенных portable-клиентов недоступен (нет psutil)."
        )
        return []

    roots: list[ScanRoot] = []
    seen: set[tuple[str, str]] = set()
    adjacent_config_names = (
        "config",
        "configs",
        "profiles",
        "guiConfigs",
        "guiProfiles",
        "data",
    )
    try:
        processes = psutil.process_iter(attrs=["name", "exe"])
        for process in processes:
            try:
                info = process.info
                client = _client_for_process(info.get("name") or "")
                executable = info.get("exe")
                if not client or not executable:
                    continue
                executable_path = Path(executable)
                candidates = [executable_path.parent]
                candidates.extend(
                    executable_path.parent / directory
                    for directory in adjacent_config_names
                )
                for candidate in candidates:
                    if not candidate.is_dir():
                        continue
                    try:
                        identity = (client, str(candidate.resolve()).casefold())
                    except OSError:
                        continue
                    if identity not in seen:
                        seen.add(identity)
                        roots.append(ScanRoot(client, candidate))
            except (OSError, PermissionError, psutil.Error):
                continue
    except (OSError, psutil.Error):
        warnings.append(
            "Не удалось получить список запущенных процессов; проверены стандартные пути."
        )
    return roots


def _walk_profile_files(root: Path) -> Iterable[Path]:
    """Walk a bounded set of profile-like files without following symlinks."""

    if root.is_symlink() or not root.is_dir():
        return
    root = root.resolve()
    count = 0
    for current, directories, filenames in os.walk(
        root, topdown=True, followlinks=False
    ):
        current_path = Path(current)
        try:
            depth = len(current_path.relative_to(root).parts)
        except ValueError:
            directories[:] = []
            continue
        directories[:] = [
            name
            for name in directories
            if name.casefold() not in _IGNORED_DIRS
            and not (current_path / name).is_symlink()
        ]
        if depth >= MAX_DEPTH:
            directories[:] = []
        for filename in filenames:
            path = current_path / filename
            if path.suffix.casefold() not in _ALLOWED_SUFFIXES or path.is_symlink():
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size <= 0 or size > MAX_PROFILE_BYTES:
                continue
            yield path
            count += 1
            if count >= MAX_FILES_PER_ROOT:
                return


def scan_profiles(
    extra_dirs: Iterable[str | Path] = (),
    *,
    include_defaults: bool = True,
) -> ScanReport:
    """Find local profiles, parse supported endpoints, and deduplicate them.

    Standard roots cover common per-user app-data locations. If psutil is
    installed, the scanner also checks the executable directory of matching
    VPN clients that are currently running (useful for portable copies).
    ``extra_dirs`` is intended for explicit opt-in scans of a custom folder.
    """

    warnings: list[str] = []
    roots: list[ScanRoot] = []
    if include_defaults:
        roots.extend(_standard_roots())
        roots.extend(_portable_roots(warnings))
    roots.extend(
        ScanRoot("Другая папка", Path(path).expanduser()) for path in extra_dirs
    )

    unique_roots: list[ScanRoot] = []
    seen_roots: set[str] = set()
    for root in roots:
        try:
            if not root.path.is_dir():
                continue
            key = str(root.path.resolve()).casefold()
        except OSError:
            continue
        if key in seen_roots:
            continue
        seen_roots.add(key)
        unique_roots.append(root)

    clients = tuple(dict.fromkeys(root.client for root in unique_roots))
    found: list[Node] = []
    scanned_files = 0
    skipped_files = 0
    seen_files: set[str] = set()

    for root in unique_roots:
        for path in _walk_profile_files(root.path):
            try:
                key = str(path.resolve()).casefold()
            except OSError:
                continue
            if key in seen_files:
                continue
            seen_files.add(key)
            if scanned_files >= MAX_TOTAL_FILES:
                warnings.append(
                    "Достигнут лимит сканирования файлов; часть профилей пропущена."
                )
                break
            scanned_files += 1
            try:
                found.extend(parse_profile_file(path, root.client))
            except (OSError, ValueError, TypeError, RecursionError):
                # A malformed/corrupt third-party file must not stop the full scan.
                skipped_files += 1
        if scanned_files >= MAX_TOTAL_FILES:
            break

    if skipped_files:
        warnings.append(
            f"Не удалось прочитать {skipped_files} файл(ов); остальные профили обработаны."
        )

    return ScanReport(
        nodes=merge_nodes(found),
        clients=clients,
        files_scanned=scanned_files,
        profiles_found=len(found),
        warnings=tuple(dict.fromkeys(warnings)),
    )

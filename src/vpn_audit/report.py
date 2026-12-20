"""Export reports without raw configs, local paths, or authentication material."""

from __future__ import annotations

import csv
import json
from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

from .discovery import ScanReport
from .models import ProbeResult


def _result_row(result: ProbeResult) -> dict[str, object]:
    return {
        "name": result.node.name,
        "clients": ", ".join(result.node.clients),
        "protocol": result.node.protocol,
        "host": result.node.host,
        "port": result.node.port,
        "status": result.status.value,
        "method": result.method.value,
        "target_host": result.target_host,
        "http_statuses": ",".join(map(str, result.http_statuses)) or None,
        "latency_ms": round(result.latency_ms, 2)
        if result.latency_ms is not None
        else None,
        "jitter_ms": round(result.jitter_ms, 2)
        if result.jitter_ms is not None
        else None,
        "message": result.message,
    }


def export_report(
    path: str | Path, results: Iterable[ProbeResult], scan: ScanReport
) -> Path:
    """Write a JSON or CSV report. The extension selects the format."""

    destination = Path(path)
    result_list = tuple(results)
    destination.parent.mkdir(parents=True, exist_ok=True)
    suffix = destination.suffix.casefold()

    if suffix == ".json":
        counts = Counter(result.status.value for result in result_list)
        methods = sorted({result.method.value for result in result_list})
        document = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scope": methods or ["no network probe"],
            "summary": {
                "clients": list(scan.clients),
                "files_scanned": scan.files_scanned,
                "profiles_found_before_deduplication": scan.profiles_found,
                "unique_profiles": len(scan.nodes),
                "unique_endpoints": len(
                    {
                        (node.protocol.casefold(), node.host.casefold(), node.port)
                        for node in scan.nodes
                    }
                ),
                "status_counts": dict(counts),
            },
            "results": [_result_row(result) for result in result_list],
            "warnings": list(scan.warnings),
        }
        destination.write_text(
            json.dumps(document, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    else:
        with destination.open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=(
                    "name",
                    "clients",
                    "protocol",
                    "host",
                    "port",
                    "status",
                    "method",
                    "target_host",
                    "http_statuses",
                    "latency_ms",
                    "jitter_ms",
                    "message",
                ),
            )
            writer.writeheader()
            writer.writerows(_result_row(result) for result in result_list)
    return destination

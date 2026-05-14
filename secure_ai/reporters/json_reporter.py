from __future__ import annotations

from pathlib import Path

from secure_ai.models import ScanReport


def write_json_report(report: ScanReport, output: Path) -> Path:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return output

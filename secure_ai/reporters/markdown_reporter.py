from __future__ import annotations

from pathlib import Path

from secure_ai.models import ScanReport


def write_markdown_report(report: ScanReport, output: Path) -> Path:
    output.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# secure-ai Security Report",
        "",
        f"Generated: {report.generated_at.isoformat()}",
        f"Target: `{report.target_path}`",
        "",
        "## Summary",
        "",
        f"- Total findings: {report.summary.total}",
        f"- Critical: {report.summary.critical}",
        f"- High: {report.summary.high}",
        f"- Medium: {report.summary.medium}",
        f"- Low: {report.summary.low}",
        "",
        "## Findings",
        "",
    ]
    if not report.findings:
        lines.append("No findings detected.")
    for finding in report.findings:
        location = finding.file_path
        if finding.line_number:
            location += f":{finding.line_number}"
        lines.extend(
            [
                f"### {finding.title}",
                "",
                f"- ID: `{finding.id}`",
                f"- Severity: **{finding.severity.value.upper()}**",
                f"- Source: `{finding.scanner_source.value}`",
                f"- Location: `{location}`",
                f"- Evidence: `{finding.evidence_preview}`",
                "",
                f"**Explanation:** {finding.explanation}",
                "",
                f"**Recommendation:** {finding.recommendation}",
                "",
            ]
        )
    output.write_text("\n".join(lines), encoding="utf-8")
    return output

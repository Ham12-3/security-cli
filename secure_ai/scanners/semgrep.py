from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from secure_ai.models import ScannerSource, SecurityFinding, Severity
from secure_ai.utils.files import iter_files, read_text_safely, relative_path
from secure_ai.utils.masking import mask_evidence, truncate_preview


LOCAL_PATTERNS: tuple[tuple[re.Pattern[str], str, Severity, str, str], ...] = (
    (
        re.compile(r"\beval\s*\("),
        "Use of eval",
        Severity.high,
        "Dynamic evaluation can execute attacker-controlled code if any input reaches it.",
        "Replace eval with explicit parsing or a constrained dispatch table.",
    ),
    (
        re.compile(r"\bexec\s*\("),
        "Use of exec",
        Severity.high,
        "Dynamic code execution is difficult to secure and can turn input handling bugs into code execution.",
        "Avoid exec; use explicit functions or a safe parser for the intended data format.",
    ),
    (
        re.compile(r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True"),
        "subprocess with shell=True",
        Severity.high,
        "Running commands through a shell increases command-injection risk.",
        "Pass command arguments as a list and keep shell=False unless there is a documented, reviewed need.",
    ),
    (
        re.compile(r"\bpickle\.loads?\s*\("),
        "Unsafe pickle deserialization",
        Severity.high,
        "Pickle can execute code during deserialization and is unsafe for untrusted data.",
        "Use JSON or another safe serialization format for untrusted input.",
    ),
    (
        re.compile(r"yaml\.load\s*\([^)]*(?:Loader\s*=\s*yaml\.Loader|Loader\s*=\s*Loader)?"),
        "Potential unsafe YAML load",
        Severity.medium,
        "Unsafe YAML loaders can construct arbitrary Python objects from input.",
        "Use yaml.safe_load for untrusted YAML content.",
    ),
    (
        re.compile(r"verify\s*=\s*False"),
        "TLS certificate verification disabled",
        Severity.high,
        "Disabling TLS verification makes HTTPS connections vulnerable to interception.",
        "Remove verify=False and fix certificate trust configuration instead.",
    ),
    (
        re.compile(r"DEBUG\s*=\s*True"),
        "Debug mode enabled",
        Severity.medium,
        "Debug mode can expose sensitive runtime details if enabled outside local development.",
        "Read debug settings from environment-specific configuration and default to disabled.",
    ),
)


def scan_insecure_patterns(target: Path) -> list[SecurityFinding]:
    root = target.resolve()
    base = root if root.is_dir() else root.parent
    findings: list[SecurityFinding] = []
    for file_path in iter_files(root):
        if file_path.suffix.lower() not in {".py", ".js", ".ts", ".jsx", ".tsx", ".yaml", ".yml"}:
            continue
        text = read_text_safely(file_path)
        if text is None:
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            match_line = _strip_string_literals(line)
            for regex, title, severity, explanation, recommendation in LOCAL_PATTERNS:
                if regex.search(match_line):
                    findings.append(
                        SecurityFinding(
                            title=title,
                            severity=severity,
                            file_path=relative_path(file_path, base),
                            line_number=line_number,
                            evidence_preview=truncate_preview(mask_evidence(line)),
                            explanation=explanation,
                            recommendation=recommendation,
                            scanner_source=ScannerSource.code,
                        )
                    )
    return findings


def _strip_string_literals(line: str) -> str:
    return re.sub(r"(?i)(?:\b[rubf]+)?(['\"])(?:\\.|(?!\1).)*\1", '""', line)


def run_semgrep(target: Path) -> tuple[list[SecurityFinding], str]:
    if not shutil.which("semgrep"):
        return [], "semgrep not installed"
    command = ["semgrep", "--config", "p/security-audit", "--json", "--quiet", str(target)]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], f"semgrep failed: {exc}"
    if not completed.stdout:
        return [], completed.stderr.strip() or "semgrep produced no output"
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return [], "semgrep output was not valid JSON"

    root = target.resolve() if target.is_dir() else target.resolve().parent
    findings: list[SecurityFinding] = []
    for result in payload.get("results", []):
        extra = result.get("extra", {})
        severity = _map_severity(extra.get("severity"))
        path = Path(result.get("path", "unknown"))
        findings.append(
            SecurityFinding(
                title=extra.get("message") or result.get("check_id", "Semgrep finding"),
                severity=severity,
                file_path=relative_path(path, root),
                line_number=result.get("start", {}).get("line"),
                evidence_preview=truncate_preview(mask_evidence(extra.get("lines", ""))),
                explanation="Semgrep matched a static-analysis rule that may indicate insecure code.",
                recommendation="Review the matched code and follow the Semgrep rule guidance before shipping.",
                scanner_source=ScannerSource.semgrep,
                metadata={"check_id": result.get("check_id")},
            )
        )
    return findings, "semgrep completed"


def _map_severity(value: str | None) -> Severity:
    if not value:
        return Severity.medium
    value = value.lower()
    if value in {"error", "critical"}:
        return Severity.high
    if value == "warning":
        return Severity.medium
    return Severity.low

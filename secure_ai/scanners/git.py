from __future__ import annotations

import subprocess
from pathlib import Path

from secure_ai.models import ScannerSource, SecurityFinding, Severity
from secure_ai.utils.files import relative_path


def scan_git_state(target: Path) -> list[SecurityFinding]:
    root = _git_root(target)
    if root is None:
        return []
    findings: list[SecurityFinding] = []
    ignored = subprocess.run(["git", "-C", str(root), "status", "--short", "--ignored"], capture_output=True, text=True, check=False)
    if ignored.returncode != 0:
        return findings
    for line in ignored.stdout.splitlines():
        if not line.startswith("?? "):
            continue
        path = root / line[3:].strip()
        if path.name.endswith((".example", ".sample", ".template")):
            continue
        if any(name in line.lower() for name in (".env", "secret", "credential", "private")):
            findings.append(
                SecurityFinding(
                    title="Sensitive-looking untracked file",
                    severity=Severity.medium,
                    file_path=relative_path(path, root),
                    evidence_preview=line,
                    explanation="A file with a sensitive-looking name is untracked. These files are easy to commit accidentally.",
                    recommendation="Add local secret files to .gitignore and store real credentials outside the repository.",
                    scanner_source=ScannerSource.git,
                )
            )
    return findings


def _git_root(target: Path) -> Path | None:
    completed = subprocess.run(["git", "-C", str(target), "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        return None
    return Path(completed.stdout.strip())

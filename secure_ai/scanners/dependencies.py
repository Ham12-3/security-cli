from __future__ import annotations

import json
from pathlib import Path

import tomllib
import yaml

from secure_ai.models import ScannerSource, SecurityFinding, Severity
from secure_ai.utils.files import read_text_safely, relative_path

RISKY_PACKAGES = {
    "event-stream": "Known historical supply-chain compromise. Verify necessity and provenance.",
    "flatmap-stream": "Known malicious package associated with event-stream compromise.",
    "ctx": "Known typosquatting/malicious package incident.",
    "colourama": "Typosquat of colorama seen in malicious campaigns.",
    "request": "Deprecated package with a long-unmaintained dependency tree.",
}

DEPENDENCY_FILES = (
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "pnpm-lock.yaml",
    "package-lock.json",
)

RISKY_SCRIPT_TOKENS = ("curl ", "wget ", "Invoke-WebRequest", "bash -c", "sh -c", "powershell", "eval ", "base64")


def scan_dependencies(target: Path) -> list[SecurityFinding]:
    root = target.resolve()
    base = root if root.is_dir() else root.parent
    findings: list[SecurityFinding] = []
    files = [path for name in DEPENDENCY_FILES for path in base.rglob(name)]
    files = [path for path in files if ".git" not in path.parts and "node_modules" not in path.parts]

    for path in files:
        if path.name == "package.json":
            findings.extend(_scan_package_json(path, base))
        elif path.name == "requirements.txt":
            findings.extend(_scan_requirements(path, base))
        elif path.name == "pyproject.toml":
            findings.extend(_scan_pyproject(path, base))
        elif path.name == "Pipfile":
            findings.extend(_scan_pipfile(path, base))
        elif path.name in {"pnpm-lock.yaml", "package-lock.json"}:
            findings.extend(_scan_lockfile(path, base))
    return findings


def _finding(title: str, severity: Severity, path: Path, base: Path, evidence: str, explanation: str, recommendation: str, line: int | None = None) -> SecurityFinding:
    return SecurityFinding(
        title=title,
        severity=severity,
        file_path=relative_path(path, base),
        line_number=line,
        evidence_preview=evidence,
        explanation=explanation,
        recommendation=recommendation,
        scanner_source=ScannerSource.deps,
    )


def _scan_package_json(path: Path, base: Path) -> list[SecurityFinding]:
    text = read_text_safely(path)
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [_finding("Could not parse package.json", Severity.low, path, base, str(exc), "The dependency manifest is invalid JSON.", "Fix the JSON syntax so dependency scanning can run.")]

    findings: list[SecurityFinding] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section, {})
        if isinstance(deps, dict):
            findings.extend(_check_dependencies(path, base, deps, ecosystem="npm", section=section))

    scripts = data.get("scripts", {})
    if isinstance(scripts, dict):
        for name, script in scripts.items():
            if name in {"postinstall", "preinstall", "prepare"} or any(token.lower() in str(script).lower() for token in RISKY_SCRIPT_TOKENS):
                findings.append(
                    _finding(
                        f"Risky npm script: {name}",
                        Severity.high if name in {"postinstall", "preinstall"} else Severity.medium,
                        path,
                        base,
                        f"{name}: {script}",
                        "Install-time or shell-heavy package scripts can execute code on developer and CI machines.",
                        "Review the script, remove network-executed shell commands, and pin trusted tooling.",
                    )
                )
    return findings


def _scan_requirements(path: Path, base: Path) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    text = read_text_safely(path) or ""
    for index, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        name, version = _split_requirement(line)
        findings.extend(_check_one_dependency(path, base, name, version, line, ecosystem="python", section="requirements", line_number=index))
    return findings


def _scan_pyproject(path: Path, base: Path) -> list[SecurityFinding]:
    text = read_text_safely(path)
    if not text:
        return []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [_finding("Could not parse pyproject.toml", Severity.low, path, base, str(exc), "The dependency manifest is invalid TOML.", "Fix the TOML syntax so dependency scanning can run.")]
    findings: list[SecurityFinding] = []
    project = data.get("project", {})
    for dep in project.get("dependencies", []) if isinstance(project, dict) else []:
        name, version = _split_requirement(str(dep))
        findings.extend(_check_one_dependency(path, base, name, version, str(dep), ecosystem="python", section="project.dependencies"))
    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if isinstance(poetry_deps, dict):
        findings.extend(_check_dependencies(path, base, poetry_deps, ecosystem="python", section="tool.poetry.dependencies"))
    return findings


def _scan_pipfile(path: Path, base: Path) -> list[SecurityFinding]:
    text = read_text_safely(path)
    if not text:
        return []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [_finding("Could not parse Pipfile", Severity.low, path, base, str(exc), "The Pipfile is invalid TOML.", "Fix the TOML syntax so dependency scanning can run.")]
    findings: list[SecurityFinding] = []
    for section in ("packages", "dev-packages"):
        deps = data.get(section, {})
        if isinstance(deps, dict):
            findings.extend(_check_dependencies(path, base, deps, ecosystem="python", section=section))
    return findings


def _scan_lockfile(path: Path, base: Path) -> list[SecurityFinding]:
    text = read_text_safely(path)
    if not text:
        return []
    try:
        if path.suffix == ".json":
            json.loads(text)
        else:
            yaml.safe_load(text)
    except Exception as exc:
        return [_finding(f"Could not parse {path.name}", Severity.low, path, base, str(exc), "The lockfile could not be parsed.", "Regenerate the lockfile from a trusted package manager.")]
    return []


def _check_dependencies(path: Path, base: Path, deps: dict[str, object], *, ecosystem: str, section: str) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    for name, version in deps.items():
        findings.extend(_check_one_dependency(path, base, name, str(version), f"{name}: {version}", ecosystem=ecosystem, section=section))
    return findings


def _check_one_dependency(path: Path, base: Path, name: str, version: str | None, evidence: str, *, ecosystem: str, section: str, line_number: int | None = None) -> list[SecurityFinding]:
    normalized = name.strip().lower().replace("_", "-")
    findings: list[SecurityFinding] = []
    if normalized in RISKY_PACKAGES:
        findings.append(_finding(f"Risky dependency: {name}", Severity.high, path, base, evidence, RISKY_PACKAGES[normalized], "Remove or replace this dependency unless there is a documented business need.", line_number))
    if not version:
        findings.append(_finding(f"Unpinned dependency: {name}", Severity.medium, path, base, evidence, f"The {ecosystem} dependency in {section} is not pinned to a specific version.", "Pin dependencies to reviewed version ranges and use a lockfile for reproducible installs.", line_number))
    elif "*" in version or version.lower() in {"latest", "x", "\"*\"", "'*'"}:
        findings.append(_finding(f"Wildcard dependency version: {name}", Severity.medium, path, base, evidence, "Wildcard or latest dependency versions can change unexpectedly.", "Use an explicit version or constrained range reviewed by the team.", line_number))
    return findings


def _split_requirement(requirement: str) -> tuple[str, str | None]:
    for separator in ("==", ">=", "<=", "~=", "!=", ">", "<", "="):
        if separator in requirement:
            name, version = requirement.split(separator, 1)
            return name.strip(), f"{separator}{version.strip()}"
    return requirement.strip(), None

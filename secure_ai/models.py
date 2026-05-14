from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class ScannerSource(str, Enum):
    secrets = "secrets"
    deps = "deps"
    semgrep = "semgrep"
    git = "git"
    code = "code"


class SecurityFinding(BaseModel):
    id: str = Field(default_factory=lambda: f"SAI-{uuid4().hex[:8].upper()}")
    title: str
    severity: Severity
    file_path: str
    line_number: int | None = None
    evidence_preview: str
    explanation: str
    recommendation: str
    scanner_source: ScannerSource
    metadata: dict[str, Any] = Field(default_factory=dict)


class RiskSummary(BaseModel):
    total: int = 0
    low: int = 0
    medium: int = 0
    high: int = 0
    critical: int = 0

    @classmethod
    def from_findings(cls, findings: list[SecurityFinding]) -> "RiskSummary":
        counts = {severity.value: 0 for severity in Severity}
        for finding in findings:
            counts[finding.severity.value] += 1
        return cls(total=len(findings), **counts)


class ScanReport(BaseModel):
    tool: str = "secure-ai"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    target_path: str
    summary: RiskSummary
    findings: list[SecurityFinding]
    metadata: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def build(
        cls,
        target_path: Path,
        findings: list[SecurityFinding],
        metadata: dict[str, Any] | None = None,
    ) -> "ScanReport":
        return cls(
            target_path=str(target_path.resolve()),
            summary=RiskSummary.from_findings(findings),
            findings=findings,
            metadata=metadata or {},
        )

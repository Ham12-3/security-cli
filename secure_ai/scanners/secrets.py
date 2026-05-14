from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from secure_ai.models import ScannerSource, SecurityFinding, Severity
from secure_ai.utils.entropy import looks_high_entropy
from secure_ai.utils.files import iter_files, read_text_safely, relative_path
from secure_ai.utils.masking import mask_evidence, truncate_preview


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]
    severity: Severity
    recommendation: str


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern("OpenAI API key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), Severity.critical, "Rotate the OpenAI key, remove it from source, and load it from a secret manager or environment variable."),
    SecretPattern("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.critical, "Deactivate and rotate the AWS key, then use IAM roles or environment-based credentials."),
    SecretPattern("GitHub token", re.compile(r"\b(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9_]{20,})\b"), Severity.critical, "Revoke the GitHub token and replace it with a scoped token stored outside the repository."),
    SecretPattern("JWT token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), Severity.high, "Treat the JWT as exposed, expire it if possible, and avoid committing live tokens."),
    SecretPattern("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), Severity.critical, "Remove the private key, rotate the credential, and store private key material in a dedicated secret store."),
    SecretPattern("Database URL with password", re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]*://[^:\s]+:[^@\s]+@[^)\]\s\"']+"), Severity.critical, "Rotate the database password and move the connection string into protected configuration."),
    SecretPattern("Stripe key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), Severity.critical, "Rotate the Stripe key and keep it in encrypted environment configuration."),
    SecretPattern("Supabase key", re.compile(r"\b(?:sbp_[A-Za-z0-9_]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})\b"), Severity.high, "Move Supabase keys out of source and rotate service-role keys immediately."),
    SecretPattern("Firebase API key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), Severity.medium, "Restrict the Firebase key by app/domain and move it to environment-specific configuration."),
)

ASSIGNMENT_RE = re.compile(
    r"(?i)\b(?:secret|token|api[_-]?key|password|passwd|pwd|client[_-]?secret)\b\s*[:=]\s*[\"']?([A-Za-z0-9_./+=-]{24,})[\"']?"
)


def scan_secrets(target: Path) -> list[SecurityFinding]:
    root = target.resolve()
    findings: list[SecurityFinding] = []
    seen: set[tuple[str, int | None, str]] = set()

    for file_path in iter_files(root):
        text = read_text_safely(file_path)
        if text is None:
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            matched_specific_secret = False
            for pattern in SECRET_PATTERNS:
                for match in pattern.regex.finditer(line):
                    secret = match.group(0)
                    matched_specific_secret = True
                    key = (str(file_path), line_number, pattern.name + secret[:8])
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        SecurityFinding(
                            title=f"Possible exposed {pattern.name}",
                            severity=pattern.severity,
                            file_path=relative_path(file_path, root if root.is_dir() else root.parent),
                            line_number=line_number,
                            evidence_preview=truncate_preview(mask_evidence(line, secret)),
                            explanation=f"A value matching a {pattern.name} pattern appears in source code or configuration.",
                            recommendation=pattern.recommendation,
                            scanner_source=ScannerSource.secrets,
                            metadata={"secret_type": pattern.name},
                        )
                    )

            assignment = None if matched_specific_secret else ASSIGNMENT_RE.search(line)
            if assignment and looks_high_entropy(assignment.group(1)):
                secret = assignment.group(1)
                key = (str(file_path), line_number, "high-entropy" + secret[:8])
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        SecurityFinding(
                            title="Possible high-entropy secret",
                            severity=Severity.high,
                            file_path=relative_path(file_path, root if root.is_dir() else root.parent),
                            line_number=line_number,
                            evidence_preview=truncate_preview(mask_evidence(line, secret)),
                            explanation="A credential-like variable contains a long high-entropy value.",
                            recommendation="Verify whether this is a live secret. If so, rotate it and load it from a secret manager or environment variable.",
                            scanner_source=ScannerSource.secrets,
                            metadata={"secret_type": "generic high entropy"},
                        )
                    )
    return findings

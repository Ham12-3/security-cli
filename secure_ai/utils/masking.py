from __future__ import annotations

import re


def mask_secret(value: str, *, prefix: int = 6, suffix: int = 4) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    if len(cleaned) <= prefix + suffix:
        return "*" * len(cleaned)
    return f"{cleaned[:prefix]}...{cleaned[-suffix:]}"


def mask_evidence(text: str, secret: str | None = None) -> str:
    masked = text.rstrip("\n")
    if secret:
        return masked.replace(secret, mask_secret(secret))

    patterns = [
        r"sk-[A-Za-z0-9_-]{16,}",
        r"AKIA[0-9A-Z]{16}",
        r"github_pat_[A-Za-z0-9_]{20,}",
        r"gh[pousr]_[A-Za-z0-9_]{20,}",
        r"xox[baprs]-[A-Za-z0-9-]{20,}",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        r"[A-Za-z][A-Za-z0-9+.-]*://[^:\s]+:[^@\s]+@[^)\]\s\"']+",
    ]
    for pattern in patterns:
        masked = re.sub(pattern, lambda m: mask_secret(m.group(0)), masked)
    return masked


def truncate_preview(text: str, *, limit: int = 220) -> str:
    one_line = " ".join(text.strip().split())
    if len(one_line) <= limit:
        return one_line
    return f"{one_line[: limit - 3]}..."

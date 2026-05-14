from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def looks_high_entropy(value: str, *, min_length: int = 24, threshold: float = 4.2) -> bool:
    if len(value) < min_length:
        return False
    if value.lower() in {"true", "false", "undefined", "null", "localhost"}:
        return False
    has_digit = any(char.isdigit() for char in value)
    has_alpha = any(char.isalpha() for char in value)
    return has_digit and has_alpha and shannon_entropy(value) >= threshold

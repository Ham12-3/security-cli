from __future__ import annotations

from pathlib import Path

from secure_ai.config import DEFAULT_IGNORED_DIRS, DEFAULT_IGNORED_FILES, TEXT_EXTENSIONS


def should_ignore(path: Path, root: Path) -> bool:
    try:
        relative = path.resolve().relative_to(root.resolve())
    except ValueError:
        relative = path
    parts = set(relative.parts)
    return bool(parts & DEFAULT_IGNORED_DIRS) or path.name in DEFAULT_IGNORED_FILES


def iter_files(root: Path, *, include_lockfiles: bool = False) -> list[Path]:
    root = root.resolve()
    if root.is_file():
        return [root] if (include_lockfiles or root.name not in DEFAULT_IGNORED_FILES) else []

    files: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if should_ignore(path, root):
            if include_lockfiles and path.name in DEFAULT_IGNORED_FILES:
                pass
            else:
                continue
        if path.suffix.lower() in TEXT_EXTENSIONS or path.name in {".env", "Dockerfile", "Makefile"}:
            files.append(path)
    return files


def read_text_safely(path: Path, *, max_bytes: int = 2_000_000) -> str | None:
    try:
        if path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def relative_path(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)

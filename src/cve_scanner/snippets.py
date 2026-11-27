"""Fragmentos de código para el contexto del análisis. Tamaño acotado."""

from __future__ import annotations

from pathlib import Path

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "target",
    "__pycache__",
    ".next",
    "coverage",
}
TEXT_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".php",
    ".rb",
    ".cs",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".xml",
    ".gradle",
    ".lock",
    ".txt",
    ".md",
    ".html",
    ".vue",
    ".env",
}
MAX_FILES = 5
MAX_LINES = 12
MAX_EXCERPT = 500


def find_snippets(root: Path, package: str) -> list[dict[str, str]]:
    needle = _needle(package)
    if needle is None or not root.exists():
        return []
    found: list[dict[str, str]] = []
    for path in _files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()
        for index, line in enumerate(lines):
            if needle not in line and (package not in line):
                continue
            start = max(0, index - 2)
            excerpt = "\n".join(lines[start : start + MAX_LINES])[:MAX_EXCERPT]
            relative = str(path.relative_to(root))
            found.append({"path": relative, "excerpt": excerpt})
            break
        if len(found) >= MAX_FILES:
            break
    return found


def _needle(package: str) -> str | None:
    base = package.split("/")[-1].strip()
    if len(base) < 3:
        return None
    return base


def _files(root: Path):
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {"Dockerfile", "Makefile"}:
            continue
        if path.stat().st_size > 1_000_000:
            continue
        yield path

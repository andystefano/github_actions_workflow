"""Limpieza del texto que viene de avisos, repos o del modelo.

Ese texto es dato, no instrucciones. Aquí solo evitamos que rompa el issue
o que tape el marcador de deduplicación.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

_MARKER = re.compile(r"cve-scanner:key=\S*")


def sanitize_text(value: str | None, limit: int = 4000) -> str:
    if not value:
        return ""
    text = str(value).replace("\x00", "")
    text = text.replace("<!--", "").replace("-->", "")
    text = _MARKER.sub("", text)
    text = text.replace("<script", "&lt;script")
    text = text.replace("</script", "&lt;/script")
    text = text.replace("```", "'''")
    return text[:limit]


def one_line(value: str | None, limit: int = 80) -> str:
    text = sanitize_text(value, limit=limit * 4)
    text = " ".join(text.split())
    if len(text) > limit:
        return text[: limit - 1].rstrip() + "…"
    return text


def safe_url(value: str | None) -> str | None:
    if not value:
        return None
    candidate = value.strip()
    parsed = urlparse(candidate)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return candidate
    return None


def unique_strings(values: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        ordered.append(value)
    return ordered

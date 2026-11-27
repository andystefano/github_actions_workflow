"""Comparación de versiones y regla de 'resuelto'."""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

_LEADING_V = re.compile(r"^[vV]")
_OPERATOR = re.compile(r"^(>=|<=|>|<|=|~=)\s*")
_EPOCH = re.compile(r"^(\d+):(.+)$")


def normalize_version(value: str) -> str:
    text = value.strip()
    text = _LEADING_V.sub("", text)
    text = _OPERATOR.sub("", text)
    epoch = _EPOCH.match(text)
    if epoch:
        text = epoch.group(2)
    return text.strip()


def fixed_versions(value: str | None) -> list[str]:
    if not value:
        return []
    parts = []
    for token in value.split(","):
        cleaned = normalize_version(token)
        if cleaned:
            parts.append(cleaned)
    return parts


def compare_versions(left: str, right: str) -> int:
    """-1 si left < right, 0 si son iguales, 1 si left > right."""
    a = normalize_version(left)
    b = normalize_version(right)
    try:
        parsed_a = Version(a)
        parsed_b = Version(b)
    except InvalidVersion:
        return _compare_numeric(a, b)
    return (parsed_a > parsed_b) - (parsed_a < parsed_b)


def _compare_numeric(left: str, right: str) -> int:
    a = tuple(int(part) for part in re.findall(r"\d+", left)) or (0,)
    b = tuple(int(part) for part in re.findall(r"\d+", right)) or (0,)
    width = max(len(a), len(b))
    a += (0,) * (width - len(a))
    b += (0,) * (width - len(b))
    return (a > b) - (a < b)


def lowest_fixed(value: str | None) -> str | None:
    versions = fixed_versions(value)
    if not versions:
        return None
    lowest = versions[0]
    for candidate in versions[1:]:
        if compare_versions(candidate, lowest) < 0:
            lowest = candidate
    return lowest


def is_resolved(installed: str | None, fixed: str | None, package_present: bool = True) -> bool:
    """Resuelto si el paquete ya no está, o si la versión instalada es >= la versión con fix.

    Si hay varias versiones con fix, se usa la más baja: es la primera que corrige.
    Sin versión instalada o sin versión con fix, y con el paquete todavía presente, no está resuelto.
    """
    if not package_present:
        return True
    if not installed or not str(installed).strip() or not fixed:
        return False
    target = lowest_fixed(fixed)
    if target is None:
        return False
    return compare_versions(installed, target) >= 0

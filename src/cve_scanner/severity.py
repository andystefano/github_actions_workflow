"""Mapeo de CVSS y etiquetas de severidad. No usa la opinión del modelo."""

from __future__ import annotations

RANK = {
    "unknown": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_LABELS = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "unknown": "unknown",
    "none": "unknown",
    "negligible": "low",
}


def severity_from_score(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


def normalize_severity(label: str | None = None, score: float | None = None) -> str:
    """El puntaje CVSS manda cuando existe. Si no, se usa la etiqueta de la fuente."""
    from_score = severity_from_score(score)
    if from_score is not None:
        return from_score
    if label:
        return _LABELS.get(label.strip().lower(), "unknown")
    return "unknown"


def severity_label(severity: str) -> str:
    normalized = normalize_severity(label=severity)
    return f"severity:{normalized}"


def issue_labels(severity: str) -> list[str]:
    return [severity_label(severity), "cve", "security"]


def meets_minimum(severity: str, minimum: str) -> bool:
    left = RANK[normalize_severity(label=severity)]
    right = RANK[normalize_severity(label=minimum)]
    return left >= right


def severity_rank(severity: str) -> int:
    return RANK[normalize_severity(label=severity)]


def higher_severity(left: str, right: str) -> str:
    if severity_rank(left) >= severity_rank(right):
        return normalize_severity(label=left)
    return normalize_severity(label=right)

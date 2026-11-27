"""Construcción y fusión de hallazgos normalizados."""

from __future__ import annotations

from cve_scanner.models import Finding, canonical_vuln_id
from cve_scanner.sanitize import unique_strings
from cve_scanner.severity import higher_severity, normalize_severity
from cve_scanner.versions import is_resolved, lowest_fixed


def parse_cvss_number(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value).strip())
    except ValueError:
        return None


def normalize_cwes(values: list[str]) -> list[str]:
    normalized: list[str] = []
    for value in values:
        text = str(value).strip().upper()
        if not text:
            continue
        if text.isdigit():
            text = f"CWE-{text}"
        if text not in normalized:
            normalized.append(text)
    return normalized


def make_finding(
    *,
    repo: str,
    vuln_id: str,
    aliases: list[str],
    package: str,
    source: str,
    installed_version: str = "",
    fixed_version: str | None = None,
    severity_label: str | None = None,
    cvss_score: float | None = None,
    cvss_vector: str | None = None,
    summary: str = "",
    details: str = "",
    manifest: str | None = None,
    references: list[str] | None = None,
    cwe: list[str] | None = None,
    ecosystem: str | None = None,
    vulnerable: bool = True,
) -> Finding | None:
    if not package or not vuln_id:
        return None
    canonical = canonical_vuln_id(vuln_id, aliases)
    extra = [item for item in [vuln_id, *aliases] if item and item.upper() != canonical]
    return Finding(
        repo=repo,
        vuln_id=canonical,
        aliases=unique_strings(extra),
        package=package,
        installed_version=installed_version or "",
        fixed_version=lowest_fixed(fixed_version) if fixed_version else None,
        severity=normalize_severity(label=severity_label, score=cvss_score),
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        summary=summary or "",
        details=details or "",
        manifest=manifest,
        references=unique_strings([item for item in (references or []) if item]),
        cwe=normalize_cwes(cwe or []),
        sources=[source],
        ecosystem=ecosystem,
        vulnerable=vulnerable,
        package_present=True,
    )


def ids_overlap(left: Finding, right: Finding) -> bool:
    return bool(left.all_ids() & right.all_ids())


def combine(left: Finding, right: Finding) -> Finding:
    aliases = unique_strings([*left.aliases, *right.aliases, left.vuln_id, right.vuln_id])
    canonical = canonical_vuln_id(left.vuln_id, aliases)
    aliases = [item for item in aliases if item.upper() != canonical]
    fixed_values = [item for item in (left.fixed_version, right.fixed_version) if item]
    score = left.cvss_score if left.cvss_score is not None else right.cvss_score
    if left.cvss_score is not None and right.cvss_score is not None:
        score = max(left.cvss_score, right.cvss_score)
    return Finding(
        repo=left.repo,
        vuln_id=canonical,
        aliases=aliases,
        package=left.package,
        installed_version=left.installed_version or right.installed_version,
        fixed_version=lowest_fixed(", ".join(fixed_values)) if fixed_values else None,
        package_present=left.package_present and right.package_present,
        vulnerable=left.vulnerable or right.vulnerable,
        severity=higher_severity(left.severity, right.severity),
        cvss_score=score,
        cvss_vector=left.cvss_vector or right.cvss_vector,
        cwe=unique_strings([*left.cwe, *right.cwe]),
        epss=left.epss if left.epss is not None else right.epss,
        summary=left.summary if len(left.summary) >= len(right.summary) else right.summary,
        details=left.details or right.details,
        manifest=left.manifest or right.manifest,
        references=unique_strings([*left.references, *right.references]),
        sources=unique_strings([*left.sources, *right.sources]),
        ecosystem=left.ecosystem or right.ecosystem,
        snippets=left.snippets or right.snippets,
    )


def merge_findings(findings: list[Finding]) -> list[Finding]:
    merged: list[Finding] = []
    for finding in findings:
        match_at = None
        for index, existing in enumerate(merged):
            same_component = existing.repo == finding.repo and existing.package == finding.package
            if same_component and ids_overlap(existing, finding):
                match_at = index
                break
        if match_at is None:
            merged.append(finding)
        else:
            merged[match_at] = combine(merged[match_at], finding)
    return merged


def package_is_patched(installed: str | None, fixed: str | None) -> bool:
    return bool(installed and fixed and is_resolved(installed, fixed, True))

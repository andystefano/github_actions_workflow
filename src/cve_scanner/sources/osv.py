"""osv-scanner: matching de paquete y versión sobre manifiestos y lockfiles."""

from __future__ import annotations

from cve_scanner.models import Finding
from cve_scanner.sources.build import make_finding, parse_cvss_number


def _fixed_versions(vulnerability: dict, package: str) -> str | None:
    fixes: list[str] = []
    for affected in vulnerability.get("affected") or []:
        affected_name = ((affected.get("package") or {}).get("name")) or ""
        if affected_name and affected_name != package:
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                fixed = event.get("fixed")
                if fixed and str(fixed) not in {"0", "0.0.0"}:
                    fixes.append(str(fixed))
    if not fixes:
        return None
    return ", ".join(fixes)


def _severity(vulnerability: dict) -> tuple[str | None, float | None, str | None]:
    label = None
    specific = vulnerability.get("database_specific") or {}
    if isinstance(specific, dict) and specific.get("severity"):
        label = str(specific["severity"])
    score = None
    vector = None
    for item in vulnerability.get("severity") or []:
        if not isinstance(item, dict):
            continue
        raw = item.get("score")
        number = parse_cvss_number(raw)
        if number is not None:
            score = number
        elif isinstance(raw, str) and raw.upper().startswith("CVSS:"):
            vector = raw
        elif isinstance(raw, str) and label is None:
            label = raw
    return label, score, vector


def parse_osv(document: dict, repo: str) -> list[Finding]:
    findings: list[Finding] = []
    for result in document.get("results") or []:
        manifest = ((result.get("source") or {}).get("path")) or None
        for entry in result.get("packages") or []:
            info = entry.get("package") or {}
            name = str(info.get("name") or "")
            for vulnerability in entry.get("vulnerabilities") or []:
                label, score, vector = _severity(vulnerability)
                references = [
                    item.get("url")
                    for item in (vulnerability.get("references") or [])
                    if isinstance(item, dict) and item.get("url")
                ]
                finding = make_finding(
                    repo=repo,
                    vuln_id=str(vulnerability.get("id") or ""),
                    aliases=[str(item) for item in vulnerability.get("aliases") or []],
                    package=name,
                    source="osv",
                    installed_version=str(info.get("version") or ""),
                    fixed_version=_fixed_versions(vulnerability, name),
                    severity_label=label,
                    cvss_score=score,
                    cvss_vector=vector,
                    summary=str(vulnerability.get("summary") or ""),
                    details=str(vulnerability.get("details") or ""),
                    manifest=str(manifest) if manifest else None,
                    references=references,
                    ecosystem=info.get("ecosystem"),
                )
                if finding:
                    findings.append(finding)
    return findings

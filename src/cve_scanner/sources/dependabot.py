"""Alertas de Dependabot de la organización, usadas para cruzar y confirmar."""

from __future__ import annotations

from cve_scanner.models import Finding
from cve_scanner.sources.build import make_finding, package_is_patched, parse_cvss_number


def parse_dependabot_alert(alert: dict, installed_version: str | None = None) -> Finding | None:
    repository = (alert.get("repository") or {}).get("name") or ""
    advisory = alert.get("security_advisory") or {}
    vulnerability = alert.get("security_vulnerability") or {}
    dependency = alert.get("dependency") or {}
    package = ((vulnerability.get("package") or {}).get("name")) or ((dependency.get("package") or {}).get("name")) or ""
    patched = ((vulnerability.get("first_patched_version") or {}).get("identifier")) or None
    cvss = advisory.get("cvss") or {}
    score = parse_cvss_number(cvss.get("score") if isinstance(cvss, dict) else None)
    vector = cvss.get("vector_string") if isinstance(cvss, dict) else None
    cwes: list[str] = []
    for item in advisory.get("cwes") or []:
        if isinstance(item, dict) and (item.get("cwe_id") or item.get("cwe")):
            cwes.append(str(item.get("cwe_id") or item.get("cwe")))
    references: list[str] = []
    if advisory.get("html_url"):
        references.append(str(advisory["html_url"]))
    if alert.get("html_url"):
        references.append(str(alert["html_url"]))
    for item in advisory.get("references") or []:
        if isinstance(item, dict) and item.get("url"):
            references.append(str(item["url"]))
    installed = installed_version or ""
    aliases = [str(advisory["ghsa_id"])] if advisory.get("ghsa_id") else []
    return make_finding(
        repo=repository,
        vuln_id=str(advisory.get("cve_id") or advisory.get("ghsa_id") or ""),
        aliases=aliases,
        package=package,
        source="dependabot",
        installed_version=installed,
        fixed_version=patched,
        severity_label=advisory.get("severity"),
        cvss_score=score,
        cvss_vector=str(vector) if vector else None,
        summary=str(advisory.get("summary") or ""),
        details=str(advisory.get("description") or ""),
        manifest=dependency.get("manifest_path"),
        references=references,
        cwe=cwes,
        ecosystem=((vulnerability.get("package") or {}).get("ecosystem")),
        vulnerable=not package_is_patched(installed, patched),
    )

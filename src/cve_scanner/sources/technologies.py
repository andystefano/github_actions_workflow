"""Tecnologías que no son un paquete del repo: nginx, PostgreSQL, Redis, etc.

`config/technologies.yml` se convierte en un CycloneDX con CPE y lo escanea
Grype contra su base local. No hace falta una API ni un token de OpenCVE.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from cve_scanner.models import Finding
from cve_scanner.sources.build import make_finding, parse_cvss_number


def load_technologies(path: Path) -> dict[str, list[dict[str, str]]]:
    if not path.exists():
        return {}
    document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    repos = document.get("repos") or {}
    parsed: dict[str, list[dict[str, str]]] = {}
    for repo, body in repos.items():
        components = []
        for component in (body or {}).get("components") or []:
            vendor = str(component.get("vendor") or "").strip()
            product = str(component.get("product") or "").strip()
            version = str(component.get("version") or "").strip()
            if not product or not version:
                continue
            cpe = str(component.get("cpe") or "").strip()
            if not cpe:
                cpe_vendor = vendor or product
                cpe = f"cpe:2.3:a:{cpe_vendor}:{product}:{version}:*:*:*:*:*:*:*"
            components.append(
                {
                    "vendor": vendor or product,
                    "product": product,
                    "version": version,
                    "cpe": cpe,
                }
            )
        if components:
            parsed[str(repo)] = components
    return parsed


def cyclonedx_for(components: list[dict[str, str]]) -> dict:
    items = []
    for component in components:
        items.append(
            {
                "type": "application",
                "name": component["product"],
                "version": component["version"],
                "cpe": component["cpe"],
                "purl": f"pkg:generic/{component['product']}@{component['version']}",
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": items,
    }


def parse_grype(document: dict, repo: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in document.get("matches") or []:
        vulnerability = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        versions = ((vulnerability.get("fix") or {}).get("versions")) or []
        score = None
        vector = None
        for item in vulnerability.get("cvss") or []:
            if not isinstance(item, dict):
                continue
            number = parse_cvss_number((item.get("metrics") or {}).get("baseScore"))
            if number is not None:
                score = number
                vector = item.get("vector")
                break
        cwes = []
        for item in vulnerability.get("cwes") or []:
            if isinstance(item, dict) and item.get("cwe"):
                cwes.append(str(item["cwe"]))
            elif isinstance(item, str):
                cwes.append(item)
        finding = make_finding(
            repo=repo,
            vuln_id=str(vulnerability.get("id") or ""),
            aliases=[],
            package=str(artifact.get("name") or ""),
            source="grype",
            installed_version=str(artifact.get("version") or ""),
            fixed_version=", ".join(str(item) for item in versions) if versions else None,
            severity_label=vulnerability.get("severity"),
            cvss_score=score,
            cvss_vector=str(vector) if vector else None,
            summary=str(vulnerability.get("description") or vulnerability.get("id") or ""),
            references=[str(item) for item in vulnerability.get("urls") or []],
            cwe=cwes,
        )
        if finding:
            findings.append(finding)
    return findings

"""Trivy: filesystem, Dockerfiles, imágenes base e IaC."""

from __future__ import annotations

import re

from cve_scanner.models import Finding
from cve_scanner.sources.build import make_finding, parse_cvss_number

_FROM_LINE = re.compile(r"(?i)^FROM\s+")


def _score(vulnerability: dict) -> tuple[float | None, str | None]:
    cvss = vulnerability.get("CVSS") or {}
    if not isinstance(cvss, dict):
        return None, None
    for vendor in ("nvd", "ghsa", "redhat", "bitnami"):
        block = cvss.get(vendor) or {}
        if not isinstance(block, dict):
            continue
        for key in ("V3Score", "V40Score", "V2Score"):
            number = parse_cvss_number(block.get(key))
            if number is not None:
                vector = block.get("V3Vector") or block.get("V2Vector") or block.get("V40Vector")
                return number, str(vector) if vector else None
    return None, None


def parse_trivy(document: dict, repo: str, source: str = "trivy") -> list[Finding]:
    findings: list[Finding] = []
    for result in document.get("Results") or []:
        target = result.get("Target")
        for vulnerability in result.get("Vulnerabilities") or []:
            score, vector = _score(vulnerability)
            references = []
            if vulnerability.get("PrimaryURL"):
                references.append(str(vulnerability["PrimaryURL"]))
            references.extend(str(item) for item in vulnerability.get("References") or [])
            finding = make_finding(
                repo=repo,
                vuln_id=str(vulnerability.get("VulnerabilityID") or ""),
                aliases=[],
                package=str(vulnerability.get("PkgName") or ""),
                source=source,
                installed_version=str(vulnerability.get("InstalledVersion") or ""),
                fixed_version=vulnerability.get("FixedVersion") or None,
                severity_label=vulnerability.get("Severity"),
                cvss_score=score,
                cvss_vector=vector,
                summary=str(vulnerability.get("Title") or vulnerability.get("Description") or ""),
                details=str(vulnerability.get("Description") or ""),
                manifest=str(target) if target else None,
                references=references,
                cwe=[str(item) for item in vulnerability.get("CweIDs") or []],
            )
            if finding:
                findings.append(finding)
    return findings


def parse_trivy_packages(document: dict) -> list[dict[str, str]]:
    packages: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for result in document.get("Results") or []:
        for package in result.get("Packages") or []:
            name = str(package.get("Name") or "").strip()
            version = str(package.get("Version") or "").strip()
            if not name or (name, version) in seen:
                continue
            seen.add((name, version))
            packages.append({"name": name, "version": version})
    return packages


def count_misconfigurations(document: dict) -> int:
    return sum(len(result.get("Misconfigurations") or []) for result in document.get("Results") or [])


def docker_from_images(text: str) -> list[str]:
    images: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or not _FROM_LINE.match(stripped):
            continue
        tokens = stripped.split()
        index = 1
        while index < len(tokens) and tokens[index].startswith("--"):
            index += 1
        if index >= len(tokens):
            continue
        image = tokens[index]
        if image.lower() == "scratch" or image.startswith("$"):
            continue
        if image not in images:
            images.append(image)
    return images

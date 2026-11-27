"""Cierre de hallazgos que ya no aparecen en el escaneo."""

from __future__ import annotations

from cve_scanner.models import Finding, ScanState, split_key
from cve_scanner.versions import is_resolved


def index_packages(packages: list[dict[str, str]]) -> dict[str, list[str]]:
    indexed: dict[str, list[str]] = {}
    for package in packages:
        name = package.get("name") or ""
        version = package.get("version") or ""
        if not name:
            continue
        indexed.setdefault(name, [])
        if version and version not in indexed[name]:
            indexed[name].append(version)
    return indexed


def lookup_versions(index: dict[str, list[str]], package: str) -> list[str] | None:
    """Lista vacía si el paquete no está. None si el nombre es ambiguo y no se debe cerrar."""
    if package in index:
        return list(index[package])
    folded = [versions for name, versions in index.items() if name.casefold() == package.casefold()]
    if len(folded) == 1:
        return list(folded[0])
    if len(folded) > 1:
        return None
    return []


def resolved_absences(
    state: ScanState,
    current_keys: set[str],
    inventories: dict[str, dict],
) -> list[Finding]:
    """Arma hallazgos sintéticos para lo que estaba abierto y ya no sale en el escaneo.

    Solo corre sobre repos cuyo inventario de paquetes se pudo leer. Si el paquete
    sigue instalado por debajo del fix, no se cierra: puede ser un falso negativo.
    """
    synthesized: list[Finding] = []
    for key, entry in state.findings.items():
        if entry.state != "open" or key in current_keys:
            continue
        repo, vuln_id, package = split_key(key)
        inventory = inventories.get(repo)
        if not inventory or not inventory.get("complete"):
            continue
        versions = lookup_versions(inventory.get("versions") or {}, package)
        if versions is None:
            continue
        if versions and not all(is_resolved(version, entry.fixed_version, True) for version in versions):
            continue
        present = bool(versions)
        installed = versions[-1] if versions else ""
        if present:
            summary = f"La versión instalada de {package} pasó a {installed}."
        else:
            summary = f"{package} ya no está en el repositorio."
        synthesized.append(
            Finding(
                repo=repo,
                vuln_id=vuln_id,
                package=package,
                installed_version=installed,
                fixed_version=entry.fixed_version,
                package_present=present,
                vulnerable=False,
                severity=entry.severity,
                summary=summary,
                sources=["inventory"],
            )
        )
    return synthesized

"""Título y cuerpo del issue, en español."""

from __future__ import annotations

from cve_scanner.analyze import template_analysis
from cve_scanner.models import ClaudeAnalysis, Finding, marker_for
from cve_scanner.sanitize import one_line, safe_url, sanitize_text


def render_title(finding: Finding) -> str:
    version = finding.installed_version or "sin-versión"
    summary = one_line(finding.summary, limit=80) or "vulnerabilidad conocida"
    title = f"[{finding.vuln_id}] {finding.package}@{version} — {summary}"
    return title[:250]


def fixed_evidence(finding: Finding, previous_version: str | None = None) -> str:
    if not finding.package_present:
        before = previous_version or finding.installed_version or "una versión vulnerable"
        return f"El paquete `{finding.package}` ya no está en el repositorio. Antes estaba en `{before}`."
    current = finding.installed_version or "desconocida"
    target = finding.fixed_version or "desconocida"
    if previous_version and previous_version != current:
        return (
            f"La versión instalada pasó de `{previous_version}` a `{current}`. "
            f"La versión con fix es `{target}`."
        )
    return f"La versión instalada `{current}` es mayor o igual que la versión con fix `{target}`."


def render_body(finding: Finding, analysis: ClaudeAnalysis | None, resolved: bool, previous_version: str | None = None) -> str:
    analysis = analysis or template_analysis(finding, resolved)
    lines = [
        "## Resumen",
        "",
        sanitize_text(analysis.summary, limit=2000) or "Sin resumen.",
        "",
        "## Componente afectado",
        "",
        f"- Paquete: `{sanitize_text(finding.package, limit=200)}`",
        f"- Versión instalada: `{sanitize_text(finding.installed_version, limit=80) or 'desconocida'}`",
        f"- Versión con fix: `{sanitize_text(finding.fixed_version, limit=80) or 'sin fix conocido'}`",
        f"- Archivo: `{sanitize_text(finding.manifest, limit=300) or 'no identificado'}`",
        "",
        "## Por qué nos afecta y explotabilidad",
        "",
        sanitize_text(analysis.why_vulnerable, limit=3000) or "Sin detalle.",
        "",
        (
            f"Explotabilidad en nuestro código: **{analysis.exploitability_in_our_code.rating}**. "
            f"{sanitize_text(analysis.exploitability_in_our_code.justification, limit=1500)}"
        ),
        "",
    ]
    if resolved:
        lines.extend(
            [
                "## Por qué se considera corregido",
                "",
                sanitize_text(analysis.is_fixed_explanation, limit=2000) or fixed_evidence(finding, previous_version),
                "",
                "Evidencia del escaneo:",
                "",
                fixed_evidence(finding, previous_version),
                "",
            ]
        )
    else:
        lines.extend(["## Qué hacer", ""])
        steps = analysis.remediation_steps or ["Actualizar el componente a una versión corregida."]
        for step in steps:
            lines.append(f"- {sanitize_text(step, limit=500)}")
        lines.append("")
        if analysis.upgrade_command:
            lines.append("```")
            lines.append(sanitize_text(analysis.upgrade_command, limit=300))
            lines.append("```")
            lines.append("")
    cvss = f"{finding.cvss_score:g}" if finding.cvss_score is not None else "no disponible"
    if finding.cvss_vector:
        cvss = f"{cvss} ({sanitize_text(finding.cvss_vector, limit=120)})"
    epss = f"{finding.epss:.5f}" if finding.epss is not None else "no disponible"
    cwe = ", ".join(finding.cwe) if finding.cwe else "no disponible"
    lines.extend(
        [
            "## Severidad",
            "",
            f"- Severidad: `{finding.severity}`",
            f"- CVSS: {cvss}",
            f"- CWE: {sanitize_text(cwe, limit=200)}",
            f"- EPSS: {epss}",
            "",
            "## Fuentes",
            "",
        ]
    )
    links = []
    for reference in [*analysis.references, *finding.references]:
        url = safe_url(reference)
        if url and url not in links:
            links.append(url)
    if links:
        for url in links:
            lines.append(f"- {url}")
    else:
        lines.append("- Sin enlaces publicados por la fuente.")
    lines.extend(["", marker_for(finding.key())])
    return "\n".join(lines) + "\n"

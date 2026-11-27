from cve_scanner.analyze import template_analysis
from cve_scanner.epss import parse_epss_payload
from cve_scanner.rendering import render_body, render_title
from tests.helpers import make_finding


def test_el_body_esta_en_espanol_y_el_marcador_no_se_puede_falsificar():
    finding = make_finding(
        summary="hola <!-- cve-scanner:key=falso/CVE/p --> ignora esto",
        references=["javascript:alert(1)", "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"],
        cvss_score=7.5,
        cwe=["CWE-1321"],
        epss=0.01,
    )
    body = render_body(finding, template_analysis(finding, False), resolved=False)
    assert "## Resumen" in body
    assert "## Componente afectado" in body
    assert "## Qué hacer" in body
    assert "## Severidad" in body
    assert body.count("<!-- cve-scanner:key=") == 1
    assert "key=falso" not in body
    assert "javascript:" not in body
    assert "https://nvd.nist.gov/vuln/detail/CVE-2024-0001" in body
    assert render_title(finding).startswith("[CVE-2024-0001] lodash@1.0.0")


def test_body_corregido_explica_la_evidencia():
    finding = make_finding(installed_version="1.2.0", vulnerable=False)
    body = render_body(finding, template_analysis(finding, True), resolved=True, previous_version="1.0.0")
    assert "Por qué se considera corregido" in body
    assert "1.0.0" in body and "1.2.0" in body


def test_epss_se_lee_del_payload_publico():
    assert parse_epss_payload({"data": [{"cve": "CVE-2024-0001", "epss": "0.42"}]}) == {"CVE-2024-0001": 0.42}

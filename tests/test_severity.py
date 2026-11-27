from pathlib import Path

import yaml

from cve_scanner.severity import issue_labels, meets_minimum, normalize_severity, severity_label
from cve_scanner.sources.trivy import parse_trivy


def test_cvss_manda_sobre_la_etiqueta():
    assert normalize_severity(label="low", score=9.1) == "critical"
    assert normalize_severity(label="HIGH") == "high"
    assert normalize_severity(label="moderate") == "medium"
    assert normalize_severity(label="algo-raro") == "unknown"
    assert normalize_severity() == "unknown"


def test_label_de_severidad_y_labels_del_issue():
    assert severity_label("CRITICAL") == "severity:critical"
    assert issue_labels("high") == ["severity:high", "cve", "security"]
    assert issue_labels("unknown")[0] == "severity:unknown"


def test_el_archivo_de_labels_cubre_las_que_crea_el_codigo():
    document = yaml.safe_load(Path("config/labels.yml").read_text(encoding="utf-8"))
    names = {item["name"] for item in document["labels"]}
    for severity in ("critical", "high", "medium", "low", "unknown"):
        assert set(issue_labels(severity)).issubset(names)


def test_minimo_excluye_lo_que_esta_por_debajo_y_unknown():
    assert meets_minimum("critical", "high")
    assert meets_minimum("high", "high")
    assert not meets_minimum("medium", "high")
    assert not meets_minimum("unknown", "low")


def test_trivy_toma_el_cvss_de_nvd_no_la_etiqueta():
    document = {
        "Results": [
            {
                "Target": "Dockerfile",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-9999",
                        "PkgName": "nginx",
                        "InstalledVersion": "1.24.0",
                        "FixedVersion": "1.25.3",
                        "Severity": "LOW",
                        "Title": "overflow",
                        "CVSS": {"nvd": {"V3Score": 9.1, "V3Vector": "CVSS:3.1/AV:N"}},
                        "CweIDs": ["CWE-79"],
                        "PrimaryURL": "https://nvd.nist.gov/vuln/detail/CVE-2024-9999",
                    }
                ],
            }
        ]
    }
    finding = parse_trivy(document, "api")[0]
    assert finding.severity == "critical"
    assert issue_labels(finding.severity)[0] == "severity:critical"
    assert finding.cwe == ["CWE-79"]

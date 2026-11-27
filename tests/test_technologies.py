from cve_scanner.sources.technologies import cyclonedx_for, load_technologies, parse_grype
from cve_scanner.sources.trivy import docker_from_images


def test_technologies_genera_cpe_y_cyclonedx(tmp_path):
    path = tmp_path / "technologies.yml"
    path.write_text(
        """
repos:
  api:
    components:
      - vendor: nginx
        product: nginx
        version: "1.24.0"
      - product: redis
        version: "7.2.0"
        cpe: cpe:2.3:a:redis:redis:7.2.0:*:*:*:*:*:*:*
""",
        encoding="utf-8",
    )
    components = load_technologies(path)["api"]
    assert components[0]["cpe"] == "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"
    sbom = cyclonedx_for(components)
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["components"][1]["name"] == "redis"


def test_grype_se_normaliza():
    findings = parse_grype(
        {
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2024-1234",
                        "severity": "High",
                        "description": "request smuggling",
                        "urls": ["https://nvd.nist.gov/vuln/detail/CVE-2024-1234"],
                        "fix": {"versions": ["1.25.0"]},
                        "cvss": [{"metrics": {"baseScore": 7.5}, "vector": "CVSS:3.1/AV:N"}],
                        "cwes": [{"cwe": "CWE-444"}],
                    },
                    "artifact": {"name": "nginx", "version": "1.24.0"},
                }
            ]
        },
        "api",
    )
    assert findings[0].package == "nginx"
    assert findings[0].fixed_version == "1.25.0"
    assert findings[0].severity == "high"
    assert findings[0].sources == ["grype"]


def test_from_ignora_scratch_variables_y_platform():
    text = """
FROM --platform=linux/amd64 ubuntu:22.04 AS base
FROM scratch
FROM ${BASE_IMAGE}
# FROM debian:old
"""
    assert docker_from_images(text) == ["ubuntu:22.04"]

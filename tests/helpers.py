from cve_scanner.models import Finding


def make_finding(**overrides) -> Finding:
    data = {
        "repo": "api",
        "vuln_id": "CVE-2024-0001",
        "package": "lodash",
        "installed_version": "1.0.0",
        "fixed_version": "1.2.0",
        "severity": "high",
        "summary": "Prototype pollution",
        "vulnerable": True,
        "package_present": True,
    }
    data.update(overrides)
    return Finding(**data)

from cve_scanner.decisions import Action, reconcile
from cve_scanner.models import finding_key, marker_for, split_key
from cve_scanner.sources.build import merge_findings
from cve_scanner.sources.dependabot import parse_dependabot_alert
from cve_scanner.sources.osv import parse_osv
from tests.helpers import make_finding


def test_clave_estable_con_paquete_que_tiene_barra():
    key = finding_key("api", "CVE-2024-0001", "@scope/pkg")
    assert split_key(key) == ("api", "CVE-2024-0001", "@scope/pkg")
    assert marker_for(key) == f"<!-- cve-scanner:key={key} -->"
    assert key.count("/") == 2


def test_osv_y_dependabot_con_alias_se_fusionan_en_un_cve():
    osv = parse_osv(
        {
            "results": [
                {
                    "source": {"path": "/repo/package-lock.json"},
                    "packages": [
                        {
                            "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-xxxx-yyyy-zzzz",
                                    "aliases": ["CVE-2021-23337"],
                                    "summary": "proto",
                                    "database_specific": {"severity": "HIGH"},
                                    "affected": [
                                        {
                                            "package": {"name": "lodash"},
                                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ]
        },
        "api",
    )
    alert = parse_dependabot_alert(
        {
            "repository": {"name": "api"},
            "html_url": "https://github.com/Paykucl/api/security/dependabot/1",
            "security_advisory": {
                "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
                "cve_id": "CVE-2021-23337",
                "summary": "proto",
                "severity": "high",
                "cvss": {"score": 7.2},
                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"}],
            },
            "security_vulnerability": {
                "package": {"ecosystem": "npm", "name": "lodash"},
                "first_patched_version": {"identifier": "4.17.21"},
            },
            "dependency": {"package": {"name": "lodash"}, "manifest_path": "package-lock.json"},
        },
        "4.17.20",
    )
    merged = merge_findings([*osv, alert])
    assert len(merged) == 1
    assert merged[0].vuln_id == "CVE-2021-23337"
    assert "GHSA-XXXX-YYYY-ZZZZ" in {item.upper() for item in merged[0].aliases}
    assert merged[0].fixed_version == "4.17.21"
    assert "dependabot" in merged[0].sources and "osv" in merged[0].sources


def test_si_el_marcador_ya_existe_no_se_pide_crear_otro():
    assert reconcile(Action.create_open, False, "open") == Action.update
    assert reconcile(Action.create_open, False, None) == Action.create_open
    assert reconcile(Action.create_resolved, True, "closed") == Action.skip
    assert reconcile(Action.create_open, False, "closed") == Action.reopen


def test_dos_hallazgos_distintos_no_se_fusionan():
    left = make_finding(package="lodash")
    right = make_finding(package="express", vuln_id="CVE-2024-0002")
    assert len(merge_findings([left, right])) == 2

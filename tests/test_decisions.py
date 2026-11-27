from cve_scanner.analyze import template_analysis
from cve_scanner.decisions import Action
from cve_scanner.models import ScanState
from cve_scanner.report import build_plans, run
from cve_scanner.state import load_state, upsert_finding
from tests.helpers import make_finding


class Memory:
    def __init__(self):
        self.issues = []
        self.comments = []
        self.places = []

    def find_issue(self, repo, key, issue_number=None):
        marker = f"cve-scanner:key={key}"
        for issue in self.issues:
            if issue["repo"] == repo and marker in issue["body"]:
                return issue
        return None

    def ensure_labels(self, repo, names):
        return None

    def create_issue(self, repo, title, body, labels):
        issue = {
            "repo": repo,
            "number": len(self.issues) + 1,
            "node_id": f"N{len(self.issues) + 1}",
            "title": title,
            "body": body,
            "labels": labels,
            "state": "open",
        }
        self.issues.append(issue)
        return issue

    def update_issue(self, repo, number, *, title, body, labels, state=None):
        issue = next(item for item in self.issues if item["number"] == number and item["repo"] == repo)
        issue.update({"title": title, "body": body, "labels": labels})
        if state:
            issue["state"] = state
        return issue

    def comment(self, repo, number, body):
        self.comments.append(body)

    def place(self, node_id, kind):
        self.places.append((node_id, kind))
        return kind


def test_reglas_de_issue_nuevo_sin_cambio_y_corregido(tmp_path):
    state_path = tmp_path / "state.json"
    state_path.write_text('{"findings": {}, "cve_cache": {}}\n', encoding="utf-8")
    memory = Memory()
    vulnerable = make_finding()
    from cve_scanner.models import RepoResult

    result = RepoResult(repo="api", findings=[vulnerable], inventory_complete=True, packages=[{"name": "lodash", "version": "1.0.0"}])
    run(
        results=[result],
        alerts=[],
        state=load_state(state_path),
        state_path=state_path,
        publisher=memory,
        analyzer=template_analysis,
        min_severity="high",
        max_issues_per_repo=20,
        dry_run=False,
    )
    assert memory.issues[0]["state"] == "open"
    assert memory.places == [("N1", "triage")]
    assert memory.issues[0]["labels"] == ["severity:high", "cve", "security"]
    assert "<!-- cve-scanner:key=" in memory.issues[0]["body"]

    run(
        results=[result],
        alerts=[],
        state=load_state(state_path),
        state_path=state_path,
        publisher=memory,
        analyzer=template_analysis,
        min_severity="high",
        max_issues_per_repo=20,
        dry_run=False,
    )
    assert len(memory.issues) == 1

    fixed_inventory = RepoResult(
        repo="api",
        findings=[],
        inventory_complete=True,
        packages=[{"name": "lodash", "version": "1.2.0"}],
    )
    run(
        results=[fixed_inventory],
        alerts=[],
        state=load_state(state_path),
        state_path=state_path,
        publisher=memory,
        analyzer=template_analysis,
        min_severity="high",
        max_issues_per_repo=20,
        dry_run=False,
    )
    assert memory.issues[0]["state"] == "closed"
    assert ("N1", "done") in memory.places
    assert any("1.0.0" in comment and "1.2.0" in comment for comment in memory.comments)


def test_detectado_ya_corregido_se_crea_cerrado(tmp_path):
    memory = Memory()
    gone = make_finding(package_present=False, vulnerable=False, summary="ya no está")
    from cve_scanner.models import RepoResult

    run(
        results=[RepoResult(repo="api", findings=[gone], inventory_complete=True)],
        alerts=[],
        state=ScanState(),
        state_path=tmp_path / "state.json",
        publisher=memory,
        analyzer=template_analysis,
        min_severity="low",
        max_issues_per_repo=20,
        dry_run=False,
    )
    assert memory.issues[0]["state"] == "closed"
    assert memory.places == [("N1", "done")]


def test_cupo_y_severidad_minima():
    plans = build_plans(
        [
            make_finding(vuln_id="CVE-2024-0001", severity="critical"),
            make_finding(vuln_id="CVE-2024-0002", severity="high"),
            make_finding(vuln_id="CVE-2024-0003", severity="medium", package="leftpad"),
        ],
        ScanState(),
        {},
        min_severity="high",
        max_issues_per_repo=1,
    )
    actions = [(plan.finding.vuln_id, plan.action, plan.reason) for plan in plans]
    assert ("CVE-2024-0001", Action.create_open, "") in actions
    assert ("CVE-2024-0002", Action.skip, "cap") in actions
    assert all(plan.finding.vuln_id != "CVE-2024-0003" for plan in plans)


def test_no_cierra_si_el_paquete_sigue_por_debajo_del_fix():
    state = ScanState()
    current = make_finding()
    upsert_finding(state, current, issue_number=3, resolved=False)
    plans = build_plans(
        [],
        state,
        {"api": {"complete": True, "versions": {"lodash": ["1.0.0"]}}},
        min_severity="low",
        max_issues_per_repo=20,
    )
    assert plans == []


def test_dry_run_no_escribe(tmp_path):
    memory = Memory()
    from cve_scanner.models import RepoResult

    text = run(
        results=[RepoResult(repo="api", findings=[make_finding()], inventory_complete=True)],
        alerts=[],
        state=ScanState(),
        state_path=tmp_path / "state.json",
        publisher=memory,
        analyzer=template_analysis,
        min_severity="high",
        max_issues_per_repo=20,
        dry_run=True,
    )
    assert memory.issues == []
    assert "dry-run" in text or "create_open" in text
    assert not (tmp_path / "state.json").exists()

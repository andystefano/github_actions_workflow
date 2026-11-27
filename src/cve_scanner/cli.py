"""Punto de entrada: discover, scan y report."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from cve_scanner.analyze import ClaudeAnalyzer, template_analysis
from cve_scanner.discover import (
    applicable_ignored,
    build_matrix,
    fetch_installation_repositories,
    parse_repo_filter,
    select_repositories,
    write_github_output,
)
from cve_scanner.github_issues import GitHubClient
from cve_scanner.github_project import ProjectClient
from cve_scanner.report import Publisher, run
from cve_scanner.scan import require_tools, scan_batch
from cve_scanner.state import load_state


class LivePublisher:
    def __init__(self, github: GitHubClient, project: ProjectClient | None):
        self.github = github
        self.project = project

    def find_issue(self, repo: str, key: str, issue_number: int | None = None) -> dict | None:
        return self.github.find_issue(repo, key, issue_number)

    def ensure_labels(self, repo: str, names: list[str]) -> None:
        self.github.ensure_labels(repo, names)

    def create_issue(self, repo: str, title: str, body: str, labels: list[str]) -> dict:
        return self.github.create_issue(repo, title, body, labels)

    def update_issue(self, repo: str, number: int, *, title: str, body: str, labels: list[str], state: str | None = None) -> dict:
        return self.github.update_issue(repo, number, title=title, body=body, labels=labels, state=state)

    def comment(self, repo: str, number: int, body: str) -> None:
        self.github.comment(repo, number, body)

    def place(self, node_id: str, kind: str) -> str:
        if self.project is None:
            logging.getLogger("cve_scanner").warning("PROJECT_NUMBER no está definido; no se actualiza el Project")
            return ""
        return self.project.place(node_id, kind)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(prog="cve-scanner")
    sub = parser.add_subparsers(dest="command", required=True)

    discover = sub.add_parser("discover")
    discover.add_argument("--ignored", type=Path, default=Path("config/ignored_repos.txt"))
    discover.add_argument("--batch-size", type=int, default=7)
    discover.add_argument("--repos", default=os.environ.get("REPO_FILTER", ""))
    discover.set_defaults(func=cmd_discover)

    scan = sub.add_parser("scan")
    scan.add_argument("--repos", required=True)
    scan.add_argument("--batch-id", default="1")
    scan.add_argument("--work-dir", type=Path, default=Path("clones"))
    scan.add_argument("--technologies", type=Path, default=Path("config/technologies.yml"))
    scan.add_argument("--output", type=Path, required=True)
    scan.set_defaults(func=cmd_scan)

    report = sub.add_parser("report")
    report.add_argument("--artifacts", type=Path, default=Path("artifacts"))
    report.add_argument("--state", type=Path, default=Path("state.json"))
    report.add_argument("--prompt", type=Path, default=Path("prompts/analyze_cve.md"))
    report.add_argument("--min-severity", default=os.environ.get("MIN_SEVERITY", "high"))
    report.add_argument("--max-issues-per-repo", type=int, default=int(os.environ.get("MAX_ISSUES", "20")))
    report.add_argument("--dry-run", action="store_true", default=os.environ.get("DRY_RUN", "").lower() == "true")
    report.add_argument("--write-delay", type=float, default=2.0)
    report.set_defaults(func=cmd_report)

    args = parser.parse_args(argv)
    return args.func(args)


def cmd_discover(args: argparse.Namespace) -> int:
    org = _org()
    token = os.environ.get("CVE_SCAN_TOKEN", "")
    if not token:
        print("Falta CVE_SCAN_TOKEN", file=sys.stderr)
        return 1
    client = GitHubClient(token, org, owner_type=_owner_type())
    names = select_repositories(
        fetch_installation_repositories(client),
        applicable_ignored(args.ignored, _owner_type()),
        parse_repo_filter(args.repos),
    )
    matrix, has_repos = build_matrix(names, args.batch_size)
    output = os.environ.get("GITHUB_OUTPUT")
    write_github_output(matrix, has_repos, Path(output) if output else None)
    print(f"repos={len(names)}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    require_tools()
    org = _org()
    token = os.environ.get("CVE_SCAN_TOKEN", "")
    repos = [item.strip() for item in args.repos.split(",") if item.strip()]
    if not repos:
        args.output.write_text('{"batch_id": "%s", "repos": []}\n' % args.batch_id, encoding="utf-8")
        return 0
    if not token:
        print("Falta CVE_SCAN_TOKEN", file=sys.stderr)
        return 1
    batch = scan_batch(
        org=org,
        repos=repos,
        token=token,
        work_dir=args.work_dir,
        technologies_path=args.technologies,
        batch_id=str(args.batch_id),
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(batch.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(f"repos={len(batch.repos)} hallazgos={sum(len(item.findings) for item in batch.repos)}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    import requests

    from cve_scanner.report import load_batch_results

    state = load_state(args.state)
    results = load_batch_results(args.artifacts)
    dry_run = bool(args.dry_run)
    token = os.environ.get("CVE_SCAN_TOKEN", "")
    alerts: list[dict] = []
    publisher: Publisher | None = None
    if token:
        github = GitHubClient(token, _org(), write_delay=args.write_delay, owner_type=_owner_type())
        if not dry_run:
            project = None
            number = os.environ.get("PROJECT_NUMBER", "").strip()
            if number:
                project = ProjectClient(github, int(number))
            publisher = LivePublisher(github, project)
        try:
            if _owner_type() == "user":
                alerts = github.list_repo_dependabot_alerts(sorted({item.repo for item in results}))
            else:
                alerts = github.list_dependabot_alerts()
        except Exception:
            logging.getLogger("cve_scanner").warning("No se pudieron leer las alertas de Dependabot")
            alerts = []
    if dry_run:
        analyzer = template_analysis
    else:
        analyzer = ClaudeAnalyzer(
            prompt_path=args.prompt,
            model=os.environ.get("CLAUDE_MODEL", "claude-sonnet-5-5"),
            api_key=os.environ.get("ANTHROPIC_API_KEY", ""),
            cache=state.cve_cache,
        )
        if not os.environ.get("ANTHROPIC_API_KEY"):
            logging.getLogger("cve_scanner").warning("Sin ANTHROPIC_API_KEY; los issues usan la plantilla")
    text = run(
        results=results,
        alerts=alerts,
        state=state,
        state_path=args.state,
        publisher=publisher,
        analyzer=analyzer,
        min_severity=args.min_severity,
        max_issues_per_repo=args.max_issues_per_repo,
        dry_run=dry_run,
        session=requests.Session(),
    )
    print(text)
    return 0


def _org() -> str:
    return os.environ.get("OWNER") or os.environ.get("ORG_NAME") or "Paykucl"


def _owner_type() -> str:
    value = (os.environ.get("OWNER_TYPE") or "org").strip().lower()
    return value if value == "user" else "org"


if __name__ == "__main__":
    raise SystemExit(main())

"""Consolida, decide y publica issues, Project y state.json."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Protocol

from cve_scanner.decisions import CREATE_ACTIONS, Action, Plan, apply_repo_cap, decide, finding_resolved, reconcile
from cve_scanner.epss import fetch_epss
from cve_scanner.models import BatchResult, Finding, RepoResult, ScanState
from cve_scanner.rendering import fixed_evidence, render_body, render_title
from cve_scanner.severity import meets_minimum, severity_rank
from cve_scanner.sources.build import merge_findings
from cve_scanner.sources.dependabot import parse_dependabot_alert
from cve_scanner.sources.inventory import index_packages, lookup_versions, resolved_absences
from cve_scanner.state import load_state, save_state, upsert_finding
from cve_scanner.versions import is_resolved

LOGGER = logging.getLogger("cve_scanner.report")


class Publisher(Protocol):
    def find_issue(self, repo: str, key: str, issue_number: int | None = None) -> dict | None: ...

    def ensure_labels(self, repo: str, names: list[str]) -> None: ...

    def create_issue(self, repo: str, title: str, body: str, labels: list[str]) -> dict: ...

    def update_issue(
        self, repo: str, number: int, *, title: str, body: str, labels: list[str], state: str | None = None
    ) -> dict: ...

    def comment(self, repo: str, number: int, body: str) -> None: ...

    def place(self, node_id: str, kind: str) -> str: ...


def load_batch_results(artifacts_dir: Path) -> list[RepoResult]:
    loaded: list[RepoResult] = []
    if not artifacts_dir.exists():
        return loaded
    for path in sorted(artifacts_dir.rglob("*.json")):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            LOGGER.warning("Artifact ilegible: %s", path.name)
            continue
        if not isinstance(document, dict) or "repos" not in document:
            continue
        loaded.extend(BatchResult.model_validate(document).repos)
    return loaded


def build_plans(
    findings: list[Finding],
    state: ScanState,
    inventories: dict[str, dict],
    *,
    min_severity: str,
    max_issues_per_repo: int,
) -> list[Plan]:
    current = {finding.key() for finding in findings}
    combined = merge_findings([*findings, *resolved_absences(state, current, inventories)])
    ordered = sorted(combined, key=lambda finding: (-severity_rank(finding.severity), finding.repo, finding.key()))
    plans: list[Plan] = []
    for finding in ordered:
        previous = state.findings.get(finding.key())
        action = decide(finding, previous)
        allowed = meets_minimum(finding.severity, min_severity)
        if action in CREATE_ACTIONS and not allowed:
            continue
        if action in {Action.update, Action.reopen} and not allowed:
            continue
        plans.append(Plan(finding=finding, action=action, previous=previous))
    return apply_repo_cap(plans, max_issues_per_repo)


def inventories_from(results: list[RepoResult]) -> dict[str, dict]:
    inventories: dict[str, dict] = {}
    for result in results:
        inventories[result.repo] = {
            "complete": result.inventory_complete,
            "versions": index_packages(result.packages),
        }
    return inventories


def add_dependabot(findings: list[Finding], alerts: list[dict], inventories: dict[str, dict], repos: set[str]) -> list[Finding]:
    extra: list[Finding] = []
    for alert in alerts:
        repo = ((alert.get("repository") or {}).get("name")) or ""
        if repo not in repos:
            continue
        package = (
            (((alert.get("security_vulnerability") or {}).get("package") or {}).get("name"))
            or (((alert.get("dependency") or {}).get("package") or {}).get("name"))
            or ""
        )
        fixed = (((alert.get("security_vulnerability") or {}).get("first_patched_version") or {}).get("identifier"))
        inventory = inventories.get(repo) or {}
        versions = lookup_versions(inventory.get("versions") or {}, package) if package else []
        installed = _representative_version(versions or [], fixed)
        finding = parse_dependabot_alert(alert, installed)
        if finding and inventory.get("complete") and versions == []:
            finding.package_present = False
            finding.vulnerable = False
        if finding:
            extra.append(finding)
    return merge_findings([*findings, *extra])


def _representative_version(versions: list[str], fixed: str | None) -> str | None:
    if not versions:
        return None
    pending = [version for version in versions if not is_resolved(version, fixed, True)]
    if pending:
        return pending[0]
    return versions[-1]


def status_kind_for(action: Action) -> str | None:
    if action in {Action.create_open, Action.reopen}:
        return "triage"
    if action in {Action.create_resolved, Action.close_fixed}:
        return "done"
    return None


def comment_for(plan: Plan) -> str | None:
    previous = plan.previous.installed_version if plan.previous else None
    if plan.action in {Action.close_fixed, Action.create_resolved}:
        return fixed_evidence(plan.finding, previous)
    if plan.action == Action.reopen:
        return "El componente volvió a una versión vulnerable. Se reabre el issue."
    if plan.action == Action.update and previous and previous != plan.finding.installed_version:
        return f"Cambió la versión instalada de `{previous}` a `{plan.finding.installed_version}`."
    return None


def _write_issue(publisher, repo, existing, action, title, body, labels, comment) -> tuple[int, str | None]:
    publisher.ensure_labels(repo, labels)
    final_state = None
    if action in {Action.create_resolved, Action.close_fixed}:
        final_state = "closed"
    elif action == Action.reopen:
        final_state = "open"
    if existing is None:
        created = publisher.create_issue(repo, title, body, labels)
        number = int(created["number"])
        node_id = created.get("node_id")
        if final_state == "closed":
            closed = publisher.update_issue(repo, number, title=title, body=body, labels=labels, state="closed")
            node_id = closed.get("node_id") or node_id
    else:
        number = int(existing["number"])
        updated = publisher.update_issue(repo, number, title=title, body=body, labels=labels, state=final_state)
        node_id = updated.get("node_id") or existing.get("node_id")
    if comment:
        publisher.comment(repo, number, comment)
    return number, node_id


def run(
    *,
    results: list[RepoResult],
    alerts: list[dict],
    state: ScanState,
    state_path: Path,
    publisher: Publisher | None,
    analyzer,
    min_severity: str,
    max_issues_per_repo: int,
    dry_run: bool,
    session=None,
) -> str:
    findings = [finding for result in results for finding in result.findings]
    inventories = inventories_from(results)
    scanned = {result.repo for result in results if not any(error.startswith("clone:") for error in result.errors)}
    findings = add_dependabot(findings, alerts, inventories, scanned)
    if session is not None:
        scores = fetch_epss([finding.vuln_id for finding in findings], session)
        for finding in findings:
            if finding.vuln_id in scores:
                finding.epss = scores[finding.vuln_id]
    plans = build_plans(findings, state, inventories, min_severity=min_severity, max_issues_per_repo=max_issues_per_repo)
    lines = [
        "# Escaneo de CVEs",
        "",
        f"- Repos en esta corrida: {len(results)}",
        f"- Hallazgos consolidados: {len(findings)}",
        f"- Severidad mínima: `{min_severity}`",
        f"- Cupo de issues nuevos por repo: {max_issues_per_repo}",
        f"- Modo: {'dry-run' if dry_run else 'escritura'}",
        "",
    ]
    misconfig = sum(result.misconfig_count for result in results)
    if misconfig:
        lines.append(f"- Misconfiguraciones de IaC sin CVE (no abren issue): {misconfig}")
        lines.append("")
    for result in results:
        for error in result.errors:
            lines.append(f"- Aviso `{result.repo}`: {error}")
    if any(result.errors for result in results):
        lines.append("")
    counts = {"skip": 0, "write": 0}
    for plan in plans:
        if plan.action == Action.skip:
            counts["skip"] += 1
            reason = f" ({plan.reason})" if plan.reason else ""
            lines.append(f"- omitir `{plan.finding.repo}` `{plan.finding.vuln_id}` `{plan.finding.package}`{reason}")
            continue
        if dry_run or publisher is None:
            counts["write"] += 1
            lines.append(f"- {plan.action.value} `{plan.finding.repo}` {render_title(plan.finding)}")
            continue
        try:
            summary = _publish(plan, publisher, analyzer, state)
        except Exception as error:
            LOGGER.warning("Falló %s %s: %s", plan.finding.repo, plan.finding.vuln_id, type(error).__name__)
            lines.append(f"- error `{plan.finding.repo}` `{plan.finding.vuln_id}` ({type(error).__name__})")
            continue
        counts["write"] += 1
        lines.append(f"- {summary}")
        save_state(state_path, state)
    lines.extend(["", f"Acciones de escritura: {counts['write']}. Sin cambios: {counts['skip']}."])
    text = "\n".join(lines) + "\n"
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        Path(summary_path).write_text(text, encoding="utf-8")
    return text


def _publish(plan: Plan, publisher: Publisher, analyzer, state: ScanState) -> str:
    finding = plan.finding
    resolved = finding_resolved(finding)
    use_template = finding.sources == ["inventory"] and plan.action == Action.close_fixed
    if use_template:
        from cve_scanner.analyze import template_analysis

        analysis = template_analysis(finding, True)
    else:
        analysis = analyzer(finding, resolved)
    previous_version = plan.previous.installed_version if plan.previous else None
    title = render_title(finding)
    body = render_body(finding, analysis, resolved, previous_version)
    from cve_scanner.severity import issue_labels

    labels = issue_labels(finding.severity)
    issue_number = plan.previous.issue_number if plan.previous else None
    existing = publisher.find_issue(finding.repo, finding.key(), issue_number)
    action = reconcile(plan.action, resolved, existing.get("state") if existing else None)
    if action == Action.skip and existing:
        upsert_finding(state, finding, issue_number=int(existing["number"]), resolved=resolved)
        return f"ya existe {finding.repo}#{existing['number']}"
    comment = comment_for(Plan(finding=finding, action=action, previous=plan.previous))
    number, node_id = _write_issue(publisher, finding.repo, existing, action, title, body, labels, comment)
    kind = status_kind_for(action)
    if kind and node_id:
        try:
            publisher.place(node_id, kind)
        except Exception:
            LOGGER.warning("No se pudo actualizar el Project para %s#%s", finding.repo, number)
    upsert_finding(state, finding, issue_number=number, resolved=finding_resolved(finding) or action in {Action.create_resolved, Action.close_fixed})
    return f"{action.value} {finding.repo}#{number}"

"""Qué hacer con un hallazgo. Funciones puras, sin red."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from cve_scanner.models import Finding, StateEntry
from cve_scanner.state import finding_hash


class Action(str, Enum):
    skip = "skip"
    create_open = "create_open"
    create_resolved = "create_resolved"
    close_fixed = "close_fixed"
    update = "update"
    reopen = "reopen"


CREATE_ACTIONS = {Action.create_open, Action.create_resolved}


@dataclass
class Plan:
    finding: Finding
    action: Action
    previous: StateEntry | None = None
    reason: str = ""


def finding_resolved(finding: Finding) -> bool:
    """Un hallazgo que el escáner sigue reportando como vulnerable no se cierra aquí.

    La comparación de versiones se aplica al armar el hallazgo (paquete ausente,
    o una fuente que ya trae la versión corregida). Si `vulnerable` es verdadero,
    el paquete sigue afectado.
    """
    if not finding.package_present:
        return True
    return not finding.vulnerable


def decide(finding: Finding, previous: StateEntry | None) -> Action:
    resolved = finding_resolved(finding)
    if previous is None:
        return Action.create_resolved if resolved else Action.create_open
    same = previous.analysis_hash == finding_hash(finding) and previous.issue_number
    if same:
        return Action.skip
    if not previous.issue_number:
        return Action.create_resolved if resolved else Action.create_open
    was_resolved = previous.state == "resolved"
    if resolved and not was_resolved:
        return Action.close_fixed
    if not resolved and was_resolved:
        return Action.reopen
    if resolved and was_resolved:
        return Action.skip
    return Action.update


def reconcile(action: Action, resolved: bool, existing_state: str | None) -> Action:
    """Si el issue ya existe, no se crea otro aunque state.json no lo tenga."""
    if existing_state is None or action == Action.skip:
        return action
    if resolved and existing_state == "closed":
        return Action.skip
    if resolved and existing_state == "open":
        return Action.close_fixed
    if not resolved and existing_state == "closed":
        return Action.reopen
    if action in CREATE_ACTIONS:
        return Action.update
    return action


def apply_repo_cap(plans: list[Plan], limit: int) -> list[Plan]:
    """El cupo cuenta solo issues nuevos. Cierres y actualizaciones no consumen cupo."""
    counts: dict[str, int] = {}
    capped: list[Plan] = []
    for plan in plans:
        if plan.action in CREATE_ACTIONS:
            used = counts.get(plan.finding.repo, 0)
            if used >= limit:
                capped.append(Plan(finding=plan.finding, action=Action.skip, previous=plan.previous, reason="cap"))
                continue
            counts[plan.finding.repo] = used + 1
        capped.append(plan)
    return capped

"""state.json: solo datos del escaneo, nunca secretos."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cve_scanner.models import CveCacheEntry, Finding, ScanState, StateEntry


def finding_hash(finding: Finding) -> str:
    payload = {
        "installed": finding.installed_version,
        "fixed": finding.fixed_version or "",
        "severity": finding.severity,
        "manifest": finding.manifest or "",
        "present": finding.package_present,
        "vulnerable": finding.vulnerable,
        "summary": finding.summary,
        "snippets": [snippet.excerpt for snippet in finding.snippets],
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def advisory_hash(finding: Finding) -> str:
    raw = f"{finding.vuln_id}\n{finding.summary}\n{finding.details}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def load_state(path: Path) -> ScanState:
    if not path.exists() or not path.read_text(encoding="utf-8").strip():
        return ScanState()
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return ScanState()
    return ScanState.model_validate(data)


def save_state(path: Path, state: ScanState) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = state.model_dump(mode="json")
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def upsert_finding(state: ScanState, finding: Finding, *, issue_number: int | None, resolved: bool) -> None:
    state.findings[finding.key()] = StateEntry(
        state="resolved" if resolved else "open",
        installed_version=finding.installed_version,
        fixed_version=finding.fixed_version,
        severity=finding.severity,
        analysis_hash=finding_hash(finding),
        issue_number=issue_number,
    )


def remember_cve(state: ScanState, finding: Finding, summary: str, why: str, references: list[str]) -> None:
    state.cve_cache[finding.vuln_id] = CveCacheEntry(
        summary=summary,
        why_vulnerable=why,
        references=references,
        source_hash=advisory_hash(finding),
    )

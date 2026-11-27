"""Descubre los repos de la instalación y arma la matrix del workflow."""

from __future__ import annotations

import json
from pathlib import Path

from cve_scanner.github_issues import GitHubClient, _next_link

IGNORE_TOPIC = "cve-ignore"


def load_ignored(path: Path) -> set[str]:
    names: set[str] = set()
    if not path.exists():
        return names
    for line in path.read_text(encoding="utf-8").splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if cleaned:
            names.add(cleaned)
    return names


def applicable_ignored(path: Path, owner_type: str) -> set[str]:
    """En una cuenta personal la lista de la org no aplica. Archivados, forks y el topic siguen."""
    if owner_type == "user":
        return set()
    return load_ignored(path)


def select_repositories(repos: list[dict], ignored: set[str], only: set[str] | None = None) -> list[str]:
    selected: list[str] = []
    for repo in repos:
        name = repo.get("name") or ""
        if not name or name in ignored:
            continue
        if repo.get("archived") or repo.get("fork") or repo.get("disabled"):
            continue
        topics = {str(topic).lower() for topic in repo.get("topics") or []}
        if IGNORE_TOPIC in topics:
            continue
        if only and name not in only:
            continue
        selected.append(name)
    return sorted(selected)


def build_matrix(names: list[str], batch_size: int = 7) -> tuple[dict, bool]:
    if batch_size < 1:
        raise ValueError("batch_size debe ser >= 1")
    batches = [names[index : index + batch_size] for index in range(0, len(names), batch_size)]
    include = [{"batch_id": str(number), "repos": ",".join(batch)} for number, batch in enumerate(batches, start=1)]
    if not include:
        include = [{"batch_id": "1", "repos": ""}]
    return {"include": include}, bool(names)


def write_github_output(matrix: dict, has_repos: bool, output_path: Path | None) -> None:
    rendered = json.dumps(matrix, separators=(",", ":"))
    if output_path is None:
        print(rendered)
        return
    delimiter = "CVE_SCAN_MATRIX"
    with output_path.open("a", encoding="utf-8") as handle:
        handle.write(f"matrix<<{delimiter}\n{rendered}\n{delimiter}\n")
        handle.write(f"has_repos={'true' if has_repos else 'false'}\n")


def fetch_installation_repositories(client: GitHubClient) -> list[dict]:
    repositories: list[dict] = []
    url = "https://api.github.com/installation/repositories?per_page=100"
    while url:
        response = client.request("GET", url)
        payload = client._json_or_error(response)
        if isinstance(payload, dict):
            repositories.extend(payload.get("repositories") or [])
        url = _next_link(response.headers.get("Link") or "")
    return repositories


def parse_repo_filter(value: str | None) -> set[str] | None:
    if not value or not value.strip():
        return None
    return {item.strip() for item in value.split(",") if item.strip()}

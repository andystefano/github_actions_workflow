"""Lectura y escritura de issues. El token no se registra."""

from __future__ import annotations

import logging
import time
from typing import Callable
from urllib.parse import quote

import requests

from cve_scanner.models import marker_for

LOGGER = logging.getLogger("cve_scanner.github")
API = "https://api.github.com"
LABELS = {
    "severity:critical": ("B60205", "Vulnerabilidad crítica"),
    "severity:high": ("D93F0B", "Vulnerabilidad alta"),
    "severity:medium": ("FBCA04", "Vulnerabilidad media"),
    "severity:low": ("0E8A16", "Vulnerabilidad baja"),
    "severity:unknown": ("C5DEF5", "Severidad desconocida"),
    "cve": ("5319E7", "Hallazgo de CVE"),
    "security": ("D4C5F9", "Seguridad"),
}


class GitHubError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(f"GitHub respondió {status}: {message[:300]}")
        self.status = status


class GitHubClient:
    def __init__(
        self,
        token: str,
        org: str,
        *,
        session: requests.Session | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        write_delay: float = 2.0,
        owner_type: str = "org",
    ):
        self.org = org
        self.owner_type = owner_type if owner_type == "user" else "org"
        self.sleeper = sleeper
        self.write_delay = write_delay
        self.session = session or requests.Session()
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "payku-cve-scanner",
        }

    def request(self, method: str, url: str, **kwargs) -> requests.Response:
        delay = 2.0
        response = None
        for attempt in range(5):
            response = self.session.request(method, url, headers=self.headers, timeout=60, **kwargs)
            if response.status_code in {403, 429, 502, 503} and attempt < 4:
                retry_after = response.headers.get("Retry-After")
                try:
                    wait = float(retry_after) if retry_after else delay
                except ValueError:
                    wait = delay
                self.sleeper(min(wait, 60))
                delay *= 2
                continue
            return response
        assert response is not None
        return response

    def _json_or_error(self, response: requests.Response) -> dict | list:
        if response.status_code >= 400:
            raise GitHubError(response.status_code, response.text)
        if not response.content:
            return {}
        return response.json()

    def get_issue(self, repo: str, number: int) -> dict | None:
        response = self.request("GET", f"{API}/repos/{self.org}/{repo}/issues/{number}")
        if response.status_code == 404:
            return None
        payload = self._json_or_error(response)
        return payload if isinstance(payload, dict) else None

    def find_issue(self, repo: str, key: str, issue_number: int | None = None) -> dict | None:
        marker = marker_for(key)
        if issue_number:
            issue = self.get_issue(repo, issue_number)
            if issue and marker in (issue.get("body") or ""):
                return issue
        query = quote(f'repo:{self.org}/{repo} "{marker}" in:body', safe="")
        response = self.request("GET", f"{API}/search/issues?q={query}&per_page=10")
        if response.status_code >= 400:
            LOGGER.warning("No se pudo buscar issues en %s (%s)", repo, response.status_code)
            return None
        for item in response.json().get("items") or []:
            if marker in (item.get("body") or ""):
                return item
        return None

    def ensure_labels(self, repo: str, names: list[str]) -> None:
        for name in names:
            encoded = quote(name, safe="")
            existing = self.request("GET", f"{API}/repos/{self.org}/{repo}/labels/{encoded}")
            if existing.status_code == 200:
                continue
            color, description = LABELS.get(name, ("EDEDED", name))
            created = self.request(
                "POST",
                f"{API}/repos/{self.org}/{repo}/labels",
                json={"name": name, "color": color, "description": description},
            )
            if created.status_code not in {200, 201} and created.status_code != 422:
                raise GitHubError(created.status_code, created.text)
            self.sleeper(self.write_delay)

    def create_issue(self, repo: str, title: str, body: str, labels: list[str]) -> dict:
        response = self.request(
            "POST",
            f"{API}/repos/{self.org}/{repo}/issues",
            json={"title": title, "body": body, "labels": labels},
        )
        payload = self._json_or_error(response)
        self.sleeper(self.write_delay)
        return payload if isinstance(payload, dict) else {}

    def update_issue(self, repo: str, number: int, *, title: str, body: str, labels: list[str], state: str | None = None) -> dict:
        payload: dict = {"title": title, "body": body, "labels": labels}
        if state:
            payload["state"] = state
        response = self.request("PATCH", f"{API}/repos/{self.org}/{repo}/issues/{number}", json=payload)
        data = self._json_or_error(response)
        self.sleeper(self.write_delay)
        return data if isinstance(data, dict) else {}

    def comment(self, repo: str, number: int, body: str) -> None:
        response = self.request(
            "POST",
            f"{API}/repos/{self.org}/{repo}/issues/{number}/comments",
            json={"body": body},
        )
        self._json_or_error(response)
        self.sleeper(self.write_delay)

    def list_dependabot_alerts(self) -> list[dict]:
        alerts: list[dict] = []
        url = f"{API}/orgs/{self.org}/dependabot/alerts?state=open&per_page=100"
        while url:
            response = self.request("GET", url)
            if response.status_code in {403, 404}:
                LOGGER.warning("Dependabot no está disponible para la org (%s). Se sigue sin ese cruce.", response.status_code)
                return []
            payload = self._json_or_error(response)
            if isinstance(payload, list):
                alerts.extend(payload)
            link = response.headers.get("Link") or ""
            url = _next_link(link)
        return alerts

    def list_repo_dependabot_alerts(self, repos: list[str]) -> list[dict]:
        alerts: list[dict] = []
        for repo in repos:
            url: str | None = f"{API}/repos/{self.org}/{repo}/dependabot/alerts?state=open&per_page=100"
            while url:
                response = self.request("GET", url)
                if response.status_code in {403, 404}:
                    LOGGER.warning(
                        "Dependabot no está disponible para %s/%s (%s). Se sigue sin ese cruce.",
                        self.org,
                        repo,
                        response.status_code,
                    )
                    break
                payload = self._json_or_error(response)
                if isinstance(payload, list):
                    for alert in payload:
                        if not ((alert.get("repository") or {}).get("name")):
                            alert = {**alert, "repository": {"name": repo}}
                        alerts.append(alert)
                url = _next_link(response.headers.get("Link") or "")
        return alerts


def _next_link(header: str) -> str | None:
    for part in header.split(","):
        if 'rel="next"' in part:
            start = part.find("<")
            end = part.find(">")
            if start >= 0 and end > start:
                return part[start + 1 : end]
    return None

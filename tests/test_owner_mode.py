import json
import logging

from cve_scanner.cli import _org, _owner_type
from cve_scanner.discover import applicable_ignored, select_repositories
from cve_scanner.github_issues import GitHubClient
from cve_scanner.github_project import ProjectClient


OPTIONS = [
    {"id": "OPT_BACKLOG", "name": "Backlog"},
    {"id": "OPT_DONE", "name": "Done"},
]


class _Response:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = [] if payload is None else payload
        self.headers = {}
        self.text = json.dumps(self._payload)
        self.content = self.text.encode()

    def json(self):
        return self._payload


class _Session:
    def __init__(self, responses):
        self.responses = list(responses)
        self.urls: list[str] = []
        self.bodies: list[dict] = []

    def request(self, method, url, **kwargs):
        self.urls.append(url)
        body = kwargs.get("json")
        if isinstance(body, dict):
            self.bodies.append(body)
        return self.responses.pop(0)


def test_owner_usa_org_name_y_despues_paykucl(monkeypatch):
    monkeypatch.delenv("OWNER", raising=False)
    monkeypatch.setenv("ORG_NAME", "Paykucl")
    monkeypatch.delenv("OWNER_TYPE", raising=False)
    assert _org() == "Paykucl"
    assert _owner_type() == "org"
    monkeypatch.setenv("OWNER", "")
    monkeypatch.delenv("ORG_NAME", raising=False)
    assert _org() == "Paykucl"


def test_owner_de_usuario_tiene_prioridad(monkeypatch):
    monkeypatch.setenv("OWNER", "andystefano")
    monkeypatch.setenv("ORG_NAME", "Paykucl")
    monkeypatch.setenv("OWNER_TYPE", "user")
    assert _org() == "andystefano"
    assert _owner_type() == "user"


def test_cuenta_personal_no_aplica_la_lista_ignorada(tmp_path):
    path = tmp_path / "ignored_repos.txt"
    path.write_text("websocket\n", encoding="utf-8")
    repos = [
        {"name": "websocket", "archived": False, "fork": False, "topics": []},
        {"name": "forked", "archived": False, "fork": True, "topics": []},
        {"name": "skip-me", "archived": False, "fork": False, "topics": ["CVE-IGNORE"]},
    ]
    assert select_repositories(repos, applicable_ignored(path, "user"), None) == ["websocket"]
    assert select_repositories(repos, applicable_ignored(path, "org"), None) == []


def test_project_de_usuario_consulta_user_login():
    payload = {
        "data": {
            "user": {
                "projectV2": {
                    "id": "PRJ",
                    "fields": {
                        "nodes": [
                            {
                                "__typename": "ProjectV2SingleSelectField",
                                "id": "FIELD",
                                "name": "Status",
                                "options": OPTIONS,
                            }
                        ]
                    },
                }
            }
        }
    }
    session = _Session([_Response(200, payload)])
    client = GitHubClient(
        "token",
        "andystefano",
        session=session,
        sleeper=lambda _seconds: None,
        write_delay=0,
        owner_type="user",
    )
    ProjectClient(client, 4).load()
    query = session.bodies[0]["query"]
    assert "user(login: $owner)" in query
    assert "organization(login:" not in query
    assert session.bodies[0]["variables"] == {"owner": "andystefano", "number": 4}


def test_dependabot_de_org_usa_el_endpoint_de_la_organizacion():
    session = _Session([_Response(200, [])])
    client = GitHubClient("token", "Paykucl", session=session, sleeper=lambda _seconds: None, write_delay=0)
    assert client.list_dependabot_alerts() == []
    assert session.urls == ["https://api.github.com/orgs/Paykucl/dependabot/alerts?state=open&per_page=100"]


def test_dependabot_de_usuario_pide_cada_repo(caplog):
    session = _Session([_Response(404), _Response(200, [{"number": 7}])])
    client = GitHubClient(
        "token",
        "andystefano",
        session=session,
        sleeper=lambda _seconds: None,
        write_delay=0,
        owner_type="user",
    )
    with caplog.at_level(logging.WARNING):
        alerts = client.list_repo_dependabot_alerts(["safa", "viveSenal"])
    assert session.urls == [
        "https://api.github.com/repos/andystefano/safa/dependabot/alerts?state=open&per_page=100",
        "https://api.github.com/repos/andystefano/viveSenal/dependabot/alerts?state=open&per_page=100",
    ]
    assert alerts == [{"number": 7, "repository": {"name": "viveSenal"}}]
    assert "safa" in caplog.text
    assert "404" in caplog.text


def test_dependabot_de_usuario_avisa_si_403_y_sigue(caplog):
    session = _Session([_Response(403) for _ in range(5)] + [_Response(200, [{"number": 1, "repository": {"name": "viveSenal"}}])])
    client = GitHubClient(
        "token",
        "andystefano",
        session=session,
        sleeper=lambda _seconds: None,
        write_delay=0,
        owner_type="user",
    )
    with caplog.at_level(logging.WARNING):
        alerts = client.list_repo_dependabot_alerts(["safa", "viveSenal"])
    assert session.urls[0].startswith("https://api.github.com/repos/andystefano/safa/dependabot/alerts")
    assert session.urls[-1].startswith("https://api.github.com/repos/andystefano/viveSenal/dependabot/alerts")
    assert alerts == [{"number": 1, "repository": {"name": "viveSenal"}}]
    assert "403" in caplog.text

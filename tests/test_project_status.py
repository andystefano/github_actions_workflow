import json

import pytest

from cve_scanner.github_issues import GitHubClient
from cve_scanner.github_project import ProjectClient, find_status_field, select_status_option


OPTIONS = [
    {"id": "OPT_BACKLOG", "name": "Backlog"},
    {"id": "OPT_DOING", "name": "In Progress"},
    {"id": "OPT_DONE", "name": "Done"},
]


def test_triage_es_la_primera_opcion_sin_importar_el_nombre():
    assert select_status_option(OPTIONS, "triage")["id"] == "OPT_BACKLOG"
    assert select_status_option(OPTIONS, "triage")["name"] == "Backlog"


def test_done_se_elige_por_nombre():
    assert select_status_option(OPTIONS, "done") == {"id": "OPT_DONE", "name": "Done"}
    assert select_status_option([{"id": "A", "name": " done "}, {"id": "B", "name": "Todo"}], "done")["id"] == "A"


def test_sin_done_falla():
    with pytest.raises(ValueError):
        select_status_option([{"id": "A", "name": "Todo"}], "done")


def test_encuentra_el_campo_status_entre_otros():
    field = find_status_field(
        [
            {"__typename": "ProjectV2Field", "name": "Title"},
            {"__typename": "ProjectV2SingleSelectField", "id": "FIELD", "name": "Status", "options": OPTIONS},
        ]
    )
    assert field["id"] == "FIELD"


class _Response:
    def __init__(self, payload):
        self.status_code = 200
        self._payload = payload
        self.headers = {}
        self.text = json.dumps(payload)
        self.content = self.text.encode()

    def json(self):
        return self._payload


class _Session:
    def __init__(self, payloads):
        self.payloads = list(payloads)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append(kwargs.get("json"))
        return _Response(self.payloads.pop(0))


def test_el_cliente_envia_el_id_leido_no_un_nombre_fijo():
    project_payload = {
        "data": {
            "organization": {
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
    session = _Session(
        [
            project_payload,
            {"data": {"addProjectV2ItemById": {"item": {"id": "ITEM"}}}},
            {"data": {"updateProjectV2ItemFieldValue": {"projectV2Item": {"id": "ITEM"}}}},
            {"data": {"addProjectV2ItemById": {"item": {"id": "ITEM"}}}},
            {"data": {"updateProjectV2ItemFieldValue": {"projectV2Item": {"id": "ITEM"}}}},
        ]
    )
    client = GitHubClient("token", "Paykucl", session=session, sleeper=lambda _seconds: None, write_delay=0)
    project = ProjectClient(client, 7)
    project.load()
    assert "organization(login: $org)" in session.calls[0]["query"]
    project.place("ISSUE", "triage")
    project.place("ISSUE", "done")
    written = [call["variables"]["option"] for call in session.calls if call and "option" in call.get("variables", {})]
    assert written == ["OPT_BACKLOG", "OPT_DONE"]

"""Campo Status del Project v2. Los ids se leen; no se escriben a mano."""

from __future__ import annotations

import logging

from cve_scanner.github_issues import GitHubClient

LOGGER = logging.getLogger("cve_scanner.project")
GRAPHQL = "https://api.github.com/graphql"

STATUS_QUERY = """
query($org: String!, $number: Int!) {
  organization(login: $org) {
    projectV2(number: $number) {
      id
      fields(first: 50) {
        nodes {
          __typename
          ... on ProjectV2SingleSelectField {
            id
            name
            options { id name }
          }
        }
      }
    }
  }
}
"""

USER_STATUS_QUERY = """
query($owner: String!, $number: Int!) {
  user(login: $owner) {
    projectV2(number: $number) {
      id
      fields(first: 50) {
        nodes {
          __typename
          ... on ProjectV2SingleSelectField {
            id
            name
            options { id name }
          }
        }
      }
    }
  }
}
"""

ADD_ITEM = """
mutation($project: ID!, $content: ID!) {
  addProjectV2ItemById(input: {projectId: $project, contentId: $content}) {
    item { id }
  }
}
"""

SET_STATUS = """
mutation($project: ID!, $item: ID!, $field: ID!, $option: String!) {
  updateProjectV2ItemFieldValue(input: {
    projectId: $project
    itemId: $item
    fieldId: $field
    value: {singleSelectOptionId: $option}
  }) {
    projectV2Item { id }
  }
}
"""


class ProjectClient:
    def __init__(self, github: GitHubClient, project_number: int):
        self.github = github
        self.project_number = project_number
        self.project_id = ""
        self.field_id = ""
        self.options: list[dict] = []

    def load(self) -> None:
        if getattr(self.github, "owner_type", "org") == "user":
            payload = self._graphql(USER_STATUS_QUERY, {"owner": self.github.org, "number": self.project_number})
            project = ((payload.get("data") or {}).get("user") or {}).get("projectV2") or {}
        else:
            payload = self._graphql(STATUS_QUERY, {"org": self.github.org, "number": self.project_number})
            project = ((payload.get("data") or {}).get("organization") or {}).get("projectV2") or {}
        if not project.get("id"):
            raise ValueError(f"No existe el Project número {self.project_number}")
        field = find_status_field((project.get("fields") or {}).get("nodes") or [])
        self.project_id = project["id"]
        self.field_id = field["id"]
        self.options = field.get("options") or []

    def place(self, issue_node_id: str, kind: str) -> str:
        if not self.project_id:
            self.load()
        option = select_status_option(self.options, kind)
        added = self._graphql(ADD_ITEM, {"project": self.project_id, "content": issue_node_id})
        item = (((added.get("data") or {}).get("addProjectV2ItemById") or {}).get("item") or {}).get("id")
        if not item:
            raise ValueError("GitHub no devolvió el item del Project")
        self._graphql(
            SET_STATUS,
            {"project": self.project_id, "item": item, "field": self.field_id, "option": option["id"]},
        )
        LOGGER.info("Project status %s para %s", option["name"], issue_node_id)
        return str(option["name"])

    def _graphql(self, query: str, variables: dict) -> dict:
        response = self.github.request("POST", GRAPHQL, json={"query": query, "variables": variables})
        if response.status_code >= 400:
            raise ValueError(f"GraphQL respondió {response.status_code}")
        payload = response.json()
        if payload.get("errors"):
            message = payload["errors"][0].get("message", "error de GraphQL")
            raise ValueError(message)
        return payload


def find_status_field(nodes: list[dict]) -> dict:
    for node in nodes:
        if node.get("__typename") != "ProjectV2SingleSelectField":
            continue
        if (node.get("name") or "").strip().lower() == "status":
            return node
    raise ValueError("El Project no tiene un campo Status")


def select_status_option(options: list[dict], kind: str) -> dict:
    """`triage` es la primera opción. `done` es la opción llamada Done, sin importar el id."""
    usable = [option for option in options if option.get("id") and option.get("name")]
    if not usable:
        raise ValueError("El campo Status no tiene opciones")
    if kind == "triage":
        return usable[0]
    for option in usable:
        if str(option["name"]).strip().lower() == "done":
            return option
    raise ValueError("No existe una opción Status llamada Done")

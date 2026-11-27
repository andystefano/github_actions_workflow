from cve_scanner.discover import build_matrix, load_ignored, select_repositories

IGNORED = {
    "payku-app-frontend-base",
    "ecommerce_plugins",
    "payku-app-base-backend",
    "notifylog",
    "docs-apirest-v2",
    "payku-docs-data-science",
    "votes2019",
    "docs-apirest",
    "formonboarding",
    "payku-app-backend-qa",
    "websocket",
    "repository-onu",
    "landing-page-onu-haiti-react-version2",
    "payku-backend-logs-v1",
    "payku-app-frontend-qa",
    "formonboardingv2",
    "server-integration-kyc",
    "payku-api-backend-v2",
    "onboarding7",
}


def test_la_lista_ignorada_es_la_de_la_organizacion():
    assert load_ignored(__import__("pathlib").Path("config/ignored_repos.txt")) == IGNORED


def test_excluye_archivados_forks_topic_y_la_lista():
    repos = [
        {"name": "api", "archived": False, "fork": False, "topics": []},
        {"name": "old", "archived": True, "fork": False, "topics": []},
        {"name": "forked", "archived": False, "fork": True, "topics": []},
        {"name": "skip-me", "archived": False, "fork": False, "topics": ["cve-ignore"]},
        {"name": "websocket", "archived": False, "fork": False, "topics": []},
    ]
    assert select_repositories(repos, IGNORED, None) == ["api"]
    assert select_repositories(repos, IGNORED, {"api"}) == ["api"]
    assert select_repositories(repos, IGNORED, {"no-existe"}) == []


def test_lotes_de_siete_y_matrix_vacia():
    names = [f"repo-{index}" for index in range(8)]
    matrix, has_repos = build_matrix(names, 7)
    assert has_repos
    assert matrix["include"][0]["repos"].count(",") == 6
    assert matrix["include"][1]["repos"] == "repo-7"
    empty, flag = build_matrix([], 7)
    assert flag is False
    assert empty["include"] == [{"batch_id": "1", "repos": ""}]

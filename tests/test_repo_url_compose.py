"""Deploying a GitHub project by URL from the instance form, with its compose file in a subfolder
(immich-app/immich keeps docker/docker-compose.yml next to docker/example.env)."""

from __future__ import annotations

import httpx

from slipway.services import github
from slipway.services.github import GitHubClient

IMMICH_ENV = """# The location where your uploaded files are stored
UPLOAD_LOCATION=./library
DB_DATA_LOCATION=./postgres
# TZ=Etc/UTC
IMMICH_VERSION=release
DB_PASSWORD=postgres
DB_USERNAME=postgres
DB_DATABASE_NAME=immich
"""

ROOT = [
    {"name": "README.md", "type": "file"},
    {"name": "docker", "type": "dir"},
    {"name": "server", "type": "dir"},
]
DOCKER_DIR = [
    {"name": "docker-compose.yml", "type": "file"},
    {"name": "docker-compose.dev.yml", "type": "file"},
    {"name": "example.env", "type": "file"},
    {"name": "hwaccel.ml.yml", "type": "file"},
]
REPO = {
    "id": 455229168, "full_name": "immich-app/immich", "name": "immich", "owner": {"login": "immich-app"},
    "description": "Self-hosted photo and video management", "visibility": "public", "default_branch": "main",
    "html_url": "https://github.com/immich-app/immich", "language": "TypeScript", "archived": False,
    "pushed_at": "2026-12-01T10:00:00Z",
}


def _handler(seen: list[str] | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if seen is not None:
            seen.append(path)
        if path == "/repos/immich-app/immich":
            return httpx.Response(200, json=REPO)
        base = "/repositories/455229168/contents/"
        if path == base:
            return httpx.Response(200, json=ROOT)
        if path == base + "docker":
            return httpx.Response(200, json=DOCKER_DIR)
        if path == base + "docker/example.env":
            return httpx.Response(200, text=IMMICH_ENV, headers={"content-type": "text/plain"})
        return httpx.Response(404, json={"message": "Not Found"})
    return handler


async def test_detect_finds_a_compose_file_in_the_docker_folder():
    seen: list[str] = []
    async with GitHubClient(None, transport=httpx.MockTransport(_handler(seen))) as gh:
        config = await gh.detect_config(455229168, "main")
    assert config["compose_file"] == "docker/docker-compose.yml"
    assert config["env_example"] == "docker/example.env"
    assert config["dockerfile"] is False
    # Only the folder the repository has is listed: server/ and the absent deploy/ are not asked for.
    assert seen == ["/repositories/455229168/contents/", "/repositories/455229168/contents/docker"]


async def test_detect_prefers_a_compose_file_at_the_root():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/repositories/1/contents/", "a root compose file needs no folder listing"
        return httpx.Response(200, json=[{"name": "compose.yaml", "type": "file"}, {"name": ".env.example", "type": "file"},
                                         {"name": "docker", "type": "dir"}])

    async with GitHubClient(None, transport=httpx.MockTransport(handler)) as gh:
        config = await gh.detect_config(1, "main")
    assert config["compose_file"] == "compose.yaml" and config["env_example"] == ".env.example"


async def test_import_by_url_then_read_its_sample_env(admin_client, monkeypatch):
    monkeypatch.setattr(github, "transport_factory", lambda: httpx.MockTransport(_handler()))
    resp = await admin_client.post("/api/v1/repositories/import", json={"url": "https://github.com/immich-app/immich"})
    assert resp.status_code == 200, resp.text
    repo = resp.json()
    assert repo["deployable"] is True and repo["detected_config"]["compose_file"] == "docker/docker-compose.yml"

    r = await admin_client.get(f"/api/v1/repositories/{repo['id']}/compose-env",
                               params={"branch": "main", "compose_file": "docker/docker-compose.yml"})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["example"] == "docker/example.env" and out["has_env"] is False
    assert dict(out["env"]) == {
        "UPLOAD_LOCATION": "./library", "DB_DATA_LOCATION": "./postgres", "IMMICH_VERSION": "release",
        "DB_PASSWORD": "postgres", "DB_USERNAME": "postgres", "DB_DATABASE_NAME": "immich",
    }
    assert [k for k, _ in out["env"]][:2] == ["UPLOAD_LOCATION", "DB_DATA_LOCATION"]  # file order
    assert out["relative"] == ["UPLOAD_LOCATION", "DB_DATA_LOCATION"]

    # A compose file at the root of this repository has no sample next to it.
    root = await admin_client.get(f"/api/v1/repositories/{repo['id']}/compose-env",
                                  params={"branch": "main", "compose_file": "docker-compose.yml"})
    assert root.status_code == 200 and root.json()["example"] is None
    # A folder that isn't there on the branch is not an error here (the deploy says so).
    gone = await admin_client.get(f"/api/v1/repositories/{repo['id']}/compose-env",
                                  params={"branch": "main", "compose_file": "nowhere/compose.yml"})
    assert gone.status_code == 200 and gone.json() == {"example": None, "has_env": False, "env": [], "relative": []}
    bad = await admin_client.get(f"/api/v1/repositories/{repo['id']}/compose-env",
                                 params={"branch": "main", "compose_file": "../etc/compose.yml"})
    assert bad.status_code == 400


async def test_instance_form_offers_a_github_url_with_no_repositories(admin_client):
    host = await admin_client.post("/api/v1/hosts", json={"name": "tower", "hostname": "10.0.0.5", "username": "deploy"})
    assert host.status_code in (200, 201), host.text
    page = (await admin_client.get("/instances/new")).text
    assert "data-repo-import" in page and "GitHub URL" in page
    assert "data-compose-env" in page
    # The GitHub source can be chosen (and is the default) even before any repository is known.
    tag = page.split('value="github"', 1)[1].split(">", 1)[0]
    assert "disabled" not in tag and "checked" in tag

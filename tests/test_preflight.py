"""Preflight before a deploy: the compose file's variables, the host ports it will get, and where each
hostname points, all known before anything is deployed. Routes name a service or a port, not both."""

from __future__ import annotations

import contextlib
import uuid

import httpx
import pytest
from sqlalchemy import update

from slipway.db.session import session_scope
from slipway.models import Host
from slipway.schemas import Route
from slipway.services import github, ports, preflight, switchyard

COMPOSE = """
services:
  web:
    image: ghcr.io/acme/web:${TAG:-latest}
    ports:
      - "${WEB_PORT:-8080}:80"
      - "127.0.0.1:9000:9000"
    environment:
      DATABASE_URL: postgres://app:${DB_PASSWORD:?set a database password}@db/app
      SITE: ${SITE_NAME}
  db:
    image: postgres:16
    expose: ["5432"]
  worker:
    image: ghcr.io/acme/worker
    profiles: [jobs]
    ports: ["7000:7000"]
"""

REPO = {
    "id": 77, "full_name": "acme/shop", "name": "shop", "owner": {"login": "acme"}, "description": "",
    "visibility": "public", "default_branch": "main", "html_url": "https://github.com/acme/shop",
    "language": "Go", "archived": False, "pushed_at": "2026-12-01T10:00:00Z",
}


def _github(files: dict[str, str]):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/acme/shop":
            return httpx.Response(200, json=REPO)
        base = "/repositories/77/contents/"
        if path in (base, base.rstrip("/")):
            return httpx.Response(200, json=[{"name": n, "type": "file"} for n in files if "/" not in n])
        name = path[len(base):]
        if name in files:
            return httpx.Response(200, text=files[name], headers={"content-type": "text/plain"})
        return httpx.Response(404, json={"message": "Not Found"})
    return handler


class FakeRemote:
    def __init__(self, scan: str) -> None:
        self.scan = scan

    async def run(self, command: str, **kw):
        assert command == ports.SCAN_COMMAND
        return 0, self.scan


def _fake_session(scan: str):
    @contextlib.asynccontextmanager
    async def session(target, **kw):
        yield FakeRemote(scan)
    return session


# ---------------------------------------------------------------- pure parts


def test_interpolation_follows_compose():
    interp = preflight.Interpolator({"SET": "x", "EMPTY": ""})
    assert interp.text("$$SET ${SET} $SET") == "$SET x x"
    assert interp.text("${EMPTY:-d} ${EMPTY-d} ${UNSET-d} ${UNSET:-${SET}}") == "d  d x"
    assert interp.text("${SET:+yes}${EMPTY:+no}${EMPTY+set}") == "yesset"
    assert interp.text("${EMPTY?m}") == "" and interp.failures == []
    interp.text("${EMPTY:?must}")
    interp.text("${GONE?gone}")
    assert interp.failures == ["EMPTY", "GONE"]
    assert interp.uses["EMPTY"].required == "must" and interp.uses["EMPTY"].required_nonempty


def test_compose_ports_reads_short_and_long_syntax():
    raw = ports.load_compose_yaml("""
services:
  a: {ports: ["${P:-8080}:80", "53:53/udp", "[::1]:8443:443", "3000", "9000-9001:9000-9001"]}
  b: {ports: [{target: 80, published: "8081", host_ip: 127.0.0.1}]}
  c: {ports: ["nonsense:port:here:x"]}
""")
    config = preflight.Interpolator({}).compose(raw)
    found, bad = preflight.compose_ports(config, raw)
    assert [(b.service, b.container, b.protocol, b.host, b.host_ip, b.var) for b in found] == [
        ("a", 80, "tcp", 8080, "", "P"), ("a", 53, "udp", 53, "", None), ("a", 443, "tcp", 8443, "::1", None),
        ("b", 80, "tcp", 8081, "127.0.0.1", None),
    ]
    assert bad == ["c: 'nonsense:port:here:x'"]


PUBLISHED = [
    {"service": "web", "container": 80, "host": 8080, "protocol": "tcp"},
    {"service": "web", "container": 80, "host": 8080, "protocol": "tcp", "host_ip": "::"},
    {"service": "api", "container": 3000, "host": 3001, "protocol": "tcp"},
    {"service": "api", "container": 9229, "host": 9229, "protocol": "tcp"},
    {"service": "dns", "container": 53, "host": 53, "protocol": "udp"},
]


@pytest.mark.parametrize(("route", "host", "problem"), [
    ({"service": "web"}, 8080, None),  # a service with one port needs no port
    ({"container": 3000}, 3001, None),  # a port only one service publishes needs no service
    ({"service": "api", "container": 9229}, 9229, None),
    ({"service": "api"}, None, "api publishes more than one TCP port (api 3000, api 9229): name the container port"),
    ({}, None, "this instance publishes more than one TCP port"),
    ({"service": "dns"}, None, "dns publishes no TCP port on the host"),
    ({"service": "web", "container": 81}, None, "web container port 81 is not published on the host"),
])
def test_resolve_route(route, host, problem):
    match, why = switchyard.resolve_route({"hostname": "x.example.com", **route}, PUBLISHED, by_service=True)
    if problem is None:
        assert why is None and int(match["host"]) == host
    else:
        assert match is None and why.startswith(problem)


def test_dockerfile_route_needs_no_port_with_one_mapping():
    rows = [{"service": None, "container": 3000, "host": 3005, "protocol": "tcp"}]
    match, _ = switchyard.resolve_route({"hostname": "a.example.com", "service": "ignored"}, rows, by_service=False)
    assert match["host"] == 3005


def test_route_schema_takes_a_service_alone():
    assert Route(hostname="App.Example.com", service="web").container is None
    assert Route(hostname="app.example.com", container=80).service is None


# ------------------------------------------------------------------- the API


async def _setup(admin_client, monkeypatch, files: dict[str, str], *, pinned: bool = True, scan: str = ""):
    monkeypatch.setattr(github, "transport_factory", lambda: httpx.MockTransport(_github(files)))
    monkeypatch.setattr(preflight, "open_session", _fake_session(scan))
    repo = await admin_client.post("/api/v1/repositories/import", json={"url": "https://github.com/acme/shop"})
    assert repo.status_code == 200, repo.text
    host = await admin_client.post("/api/v1/hosts", json={"name": "tower", "hostname": "10.0.0.5", "username": "deploy"})
    assert host.status_code in (200, 201), host.text
    if pinned:
        async with session_scope() as db:
            await db.execute(update(Host).where(Host.id == uuid.UUID(host.json()["id"])).values(host_key="ssh-ed25519 AAAA"))
    return repo.json()["id"], host.json()["id"]


def _body(repo_id: str, host_id: str, **extra):
    return {"name": "shop", "repository_id": repo_id, "host_id": host_id, "branch": "main",
            "build_source": "compose", "compose_file": "docker-compose.yml", **extra}


# 8080 is taken by another container; 9000 is free.
SCAN = "proc tcp 00000000:1F90\ndocker\t\t\tother-app\t0.0.0.0:8080->80/tcp\n"


async def test_preflight_finds_missing_variables_and_the_port_a_hostname_lands_on(admin_client, monkeypatch):
    repo_id, host_id = await _setup(admin_client, monkeypatch, {"docker-compose.yml": COMPOSE}, scan=SCAN)
    body = _body(repo_id, host_id, env={"UNUSED": "1"},
                 routes=[{"hostname": "shop.example.com", "service": "web"},
                         {"hostname": "db.example.com", "service": "db"},
                         {"hostname": "nope.example.com", "service": "nope"}])
    r = await admin_client.post("/api/v1/instances/preflight", json=body)
    assert r.status_code == 200, r.text
    out = r.json()
    texts = [c["text"] for c in out["checks"]]
    assert out["ok"] is False
    assert any(t.startswith("DB_PASSWORD (web) is not set, and the compose file requires it: set a database password")
               for t in texts)
    assert "SITE_NAME (web) is not set: Compose fills in an empty value" in texts
    assert any("does not use UNUSED" in t for t in texts)
    variables = {v["name"]: v for v in out["variables"]}
    assert variables["WEB_PORT"]["source"] == "default" and variables["WEB_PORT"]["default"] == "8080"
    # 8080 is used by another container: the deploy will move it, and the hostname follows.
    web80 = next(p for p in out["ports"] if p["service"] == "web" and p["container"] == 80)
    assert web80["declared"] == 8080 and web80["host"] == 8081 and "other-app" in web80["moved"]
    assert out["ports_checked"] is True
    routes = {x["hostname"]: x for x in out["routes"]}
    # web publishes 80 and 9000: naming only the service is ambiguous here.
    assert "more than one TCP port" in routes["shop.example.com"]["problem"]
    assert "only exposes 5432" in routes["db.example.com"]["problem"]
    assert routes["nope.example.com"]["problem"].startswith("there is no service nope")
    assert out["services"] == ["db", "web"]  # the profiled worker does not start

    body["env"] = {"DB_PASSWORD": "s3cret", "SITE_NAME": "Shop"}
    body["routes"] = [{"hostname": "shop.example.com", "service": "web", "container": 80},
                      {"hostname": "admin.example.com", "container": 9000}]
    out = (await admin_client.post("/api/v1/instances/preflight", json=body)).json()
    assert out["ok"] is True, out["checks"]
    routes = {x["hostname"]: x for x in out["routes"]}
    assert routes["shop.example.com"]["upstream"] == "10.0.0.5:8081"
    assert routes["admin.example.com"] == {"hostname": "admin.example.com", "service": "web", "container": 9000,
                                           "host_port": 9000, "upstream": "10.0.0.5:9000"}


async def test_preflight_stops_on_a_taken_port_without_auto_ports(admin_client, monkeypatch):
    repo_id, host_id = await _setup(admin_client, monkeypatch, {"docker-compose.yml": COMPOSE}, scan=SCAN)
    out = (await admin_client.post("/api/v1/instances/preflight", json=_body(
        repo_id, host_id, auto_ports=False, env={"DB_PASSWORD": "x", "SITE_NAME": "y"}))).json()
    assert not out["ok"]
    assert any(c["level"] == "error" and "already used by container other-app" in c["text"] for c in out["checks"])


async def test_preflight_marks_only_the_moved_publication_and_respects_scoped_overrides(admin_client, monkeypatch):
    compose = 'services: {web: {image: nginx, ports: ["8080:80", "9090:80"]}}'
    repo_id, host_id = await _setup(admin_client, monkeypatch, {"docker-compose.yml": compose}, scan=SCAN)
    body = _body(repo_id, host_id)
    url = "/api/v1/instances/preflight"
    out = (await admin_client.post(url, json=body)).json()
    assert [(p["host"], "moved" in p) for p in out["ports"]] == [(8081, True), (9090, False)]
    body["port_overrides"] = [{"service": "web", "container": 80, "declared": port, "host": port + 2}
                              for port in (8080, 9090)]
    out = (await admin_client.post(url, json=body)).json()
    assert out["ok"] and [p["host"] for p in out["ports"]] == [8082, 9092]
    del body["port_overrides"][1]["declared"]
    assert (await admin_client.post(url, json=body)).status_code == 422


async def test_preflight_without_a_pinned_host_still_checks_slipway_ports(admin_client, monkeypatch):
    repo_id, host_id = await _setup(admin_client, monkeypatch, {"docker-compose.yml": COMPOSE}, pinned=False)
    out = (await admin_client.post("/api/v1/instances/preflight", json=_body(
        repo_id, host_id, env={"DB_PASSWORD": "x", "SITE_NAME": "y"},
        routes=[{"hostname": "shop.example.com", "container": 80}]))).json()
    assert out["ports_checked"] is False
    assert any("has not passed a connection check" in c["text"] for c in out["checks"])
    assert out["routes"][0]["upstream"] == "10.0.0.5:8080"


async def test_preflight_reads_the_repository_env_and_missing_env_files(admin_client, monkeypatch):
    compose = """
services:
  app:
    image: nginx
    env_file: [.env, config/app.env]
    ports: ["${PORT}:80"]
"""
    repo_id, host_id = await _setup(admin_client, monkeypatch, {"docker-compose.yml": compose, ".env": "PORT=8088\n"})
    out = (await admin_client.post("/api/v1/instances/preflight", json=_body(
        repo_id, host_id, routes=[{"hostname": "app.example.com"}]))).json()
    assert {v["name"]: v["source"] for v in out["variables"]} == {"PORT": "repository"}
    assert any("reads env_file config/app.env, which is not in the repository" in c["text"] for c in out["checks"])
    assert out["routes"][0]["upstream"] == "10.0.0.5:8088"  # one port: the hostname needs neither


async def test_preflight_for_a_dockerfile_instance_and_a_saved_one(admin_client, monkeypatch):
    repo_id, host_id = await _setup(admin_client, monkeypatch, {"Dockerfile": "FROM nginx\n"})
    body = {"name": "site", "repository_id": repo_id, "host_id": host_id, "branch": "main",
            "build_source": "dockerfile", "ports": [{"host": 8080, "container": 80}],
            "routes": [{"hostname": "site.example.com"}], "deploy": False}
    out = (await admin_client.post("/api/v1/instances/preflight", json=body)).json()
    assert out["ok"] and out["routes"][0]["upstream"] == "10.0.0.5:8080"
    created = await admin_client.post("/api/v1/instances", json=body)
    assert created.status_code == 201, created.text
    # Saved: the instance's own settings, with the form's changes on top. The name is its own, not a clash.
    iid = created.json()["id"]
    out = (await admin_client.post(f"/api/v1/instances/{iid}/preflight", json={"ports": [{"host": 8090, "container": 80}]})).json()
    assert out["ok"], out["checks"]
    assert out["routes"][0]["upstream"] == "10.0.0.5:8090"
    out = (await admin_client.post(f"/api/v1/instances/{iid}/preflight")).json()
    assert out["routes"][0]["upstream"] == "10.0.0.5:8080"
    # A new instance with the same name is refused before it is created.
    out = (await admin_client.post("/api/v1/instances/preflight", json=body)).json()
    assert any("already exists" in c["text"] for c in out["checks"])


async def test_a_saved_route_with_only_a_service_reaches_its_published_port():
    from slipway.models import BuildSource, Instance
    inst = Instance(name="x", slug="x", build_source=BuildSource.COMPOSE,
                    routes=[{"hostname": "x.example.com", "service": "web", "container": None, "tls_mode": "auto"}],
                    published_ports=[{"service": "web", "container": 80, "host": 8081, "protocol": "tcp"}])
    inst.host = Host(name="h", hostname="10.0.0.9", username="u")
    [target] = switchyard.route_targets(inst)
    assert target.problem is None and target.upstream == "10.0.0.9:8081"


async def test_preflight_on_edit_checks_the_repository_picked(admin_client, monkeypatch):
    """The edit form can point an instance at a fork: its preflight reads the fork, on the fork's default branch."""
    fork = {**REPO, "id": 78, "full_name": "me/shop", "owner": {"login": "me"}, "default_branch": "trunk",
            "html_url": "https://github.com/me/shop"}
    upstream = _github({"Dockerfile": "FROM nginx\n"})
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/me/shop":
            return httpx.Response(200, json=fork)
        if path.startswith("/repositories/78/"):
            seen.append(f"{path} {request.url.params.get('ref')}")
            return httpx.Response(404, json={"message": "Not Found"})  # the fork has no Dockerfile
        return upstream(request)

    repo_id, host_id = await _setup(admin_client, monkeypatch, {"Dockerfile": "FROM nginx\n"})
    monkeypatch.setattr(github, "transport_factory", lambda: httpx.MockTransport(handler))
    fork_id = (await admin_client.post("/api/v1/repositories/import", json={"url": "https://github.com/me/shop"})).json()["id"]
    created = await admin_client.post("/api/v1/instances", json={
        "name": "site", "repository_id": repo_id, "host_id": host_id, "branch": "main", "build_source": "dockerfile",
        "deploy": False})
    assert created.status_code == 201, created.text
    iid = created.json()["id"]

    assert (await admin_client.post(f"/api/v1/instances/{iid}/preflight", json={"repository_id": repo_id})).json()["ok"]
    seen.clear()
    out = (await admin_client.post(f"/api/v1/instances/{iid}/preflight", json={"repository_id": fork_id})).json()
    assert not out["ok"]
    assert any(c["text"] == "me/shop has no Dockerfile on branch trunk" for c in out["checks"])
    assert "/repositories/78/contents/Dockerfile trunk" in seen

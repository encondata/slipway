"""Tideline's log agent on hosts (services/tideline.py): the integration setting, the host toggle, installs,
updates, removal and the links to an instance's logs."""

from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager

import httpx
import pytest
from sqlalchemy import select

from slipway.db.session import get_sessionmaker
from slipway.models import AppSetting, AuditEvent, Host, Instance, Repository
from slipway.services import tideline
from tests.test_deployer import FakeRemote

TOKEN = "tdt_" + "S1ipw4yT0ken" * 3
URL = "https://tideline.example.com"
COMPOSE = "name: tideline-agent\nservices:\n  vector:\n    image: timberio/vector:0.61.0-alpine\n"
VECTOR = "sources: {}\n"


class FakeTideline:
    """Enough of Tideline's API: /api/agent, the agent files and source registration with a new key each time."""

    def __init__(self) -> None:
        self.registered: list[dict] = []
        self.compose = COMPOSE
        self.status = 200
        self.calls: list[str] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(f"{request.method} {request.url.path}")
        if request.headers.get("authorization") != f"Bearer {TOKEN}":
            return httpx.Response(401, json={"error": "unauthorized", "message": "Sign in first"})
        if self.status != 200:
            return httpx.Response(self.status, json={"error": "forbidden", "message": "Needs editor"})
        path = request.url.path
        if path == "/api/agent":
            return httpx.Response(200, json={"image": "timberio/vector:0.61.0-alpine@sha256:abc"})
        if path == "/agent/compose.yaml":
            return httpx.Response(200, text=self.compose)
        if path == "/agent/vector.yaml":
            return httpx.Response(200, text=VECTOR)
        if path == "/api/sources/register" and request.method == "POST":
            body = json.loads(request.content)
            self.registered.append(body)
            return httpx.Response(201, json={"key": f"tdl_key{len(self.registered)}" + "x" * 30, "replaced": []})
        return httpx.Response(404, json={"error": "not_found", "message": "Not found"})


@pytest.fixture
def fake_tl(monkeypatch) -> FakeTideline:
    fake = FakeTideline()
    monkeypatch.setattr(tideline, "transport_factory", lambda: httpx.MockTransport(fake.handle))
    return fake


@pytest.fixture
def remote(monkeypatch) -> FakeRemote:
    fake = FakeRemote(responses={"docker inspect": "true"})

    @asynccontextmanager
    async def factory(target):
        assert target.hostname == "10.0.0.1"
        yield fake

    monkeypatch.setattr(tideline, "open_session", factory)
    return fake


@pytest.fixture
def jobs(monkeypatch) -> list:
    """The background jobs the API starts, to run them in the test."""
    started: list = []
    monkeypatch.setattr(tideline, "in_background", started.append)
    return started


async def _run(jobs: list) -> None:
    while jobs:
        await jobs.pop(0)


async def _host(*, pinned: bool = True, name: str = "Plano Docker 01", root: str = "/opt/slipway") -> uuid.UUID:
    async with get_sessionmaker()() as db:
        host = Host(name=name, hostname="10.0.0.1", username="deploy", deploy_root=root,
                    host_key="ssh-ed25519 AAAA" if pinned else None, metrics={})
        db.add(host)
        await db.commit()
        return host.id


async def _configure() -> None:
    async with get_sessionmaker()() as db:
        db.add(AppSetting(key=tideline.SETTING_KEY, value={"url": URL}, secret=TOKEN))
        await db.commit()


async def _state(host_id: uuid.UUID) -> dict:
    async with get_sessionmaker()() as db:
        host = await db.get(Host, host_id)
        return dict(host.log_agent)


# ------------------------------------------------------------------------ settings


async def test_settings_save_checks_the_token_and_never_returns_it(admin_client, fake_tl):
    resp = await admin_client.put("/api/v1/settings/tideline", json={"url": URL + "/", "token": TOKEN})
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"configured": True, "url": URL, "has_token": True, "token_prefix": TOKEN[:12]}
    assert "GET /api/agent" in fake_tl.calls
    assert TOKEN not in resp.text
    # Saving again without a token keeps the stored one.
    resp = await admin_client.put("/api/v1/settings/tideline", json={"url": URL})
    assert resp.status_code == 200 and resp.json()["has_token"]
    resp = await admin_client.post("/api/v1/settings/tideline/test")
    assert resp.status_code == 200 and "vector:0.61.0-alpine" in resp.json()["message"]
    async with get_sessionmaker()() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "settings.tideline"))).all()
        assert events and all(TOKEN not in (e.summary or "") for e in events)


async def test_settings_refuse_a_bad_token(admin_client, fake_tl):
    resp = await admin_client.put("/api/v1/settings/tideline", json={"url": URL, "token": "sy_notatidelinetoken"})
    assert resp.status_code == 422 and "tdt_" in resp.json()["detail"]
    fake_tl.status = 403
    resp = await admin_client.put("/api/v1/settings/tideline", json={"url": URL, "token": TOKEN})
    assert resp.status_code == 422 and "editor" in resp.json()["detail"]
    resp = await admin_client.get("/api/v1/settings/tideline")
    assert resp.json()["configured"] is False


async def test_settings_cannot_be_removed_while_hosts_send_logs(admin_client):
    await _configure()
    host_id = await _host()
    async with get_sessionmaker()() as db:
        host = await db.get(Host, host_id)
        host.log_agent = {"enabled": True, "status": "running"}
        await db.commit()
    resp = await admin_client.put("/api/v1/settings/tideline", json={"clear": True})
    assert resp.status_code == 409 and "Plano Docker 01" in resp.json()["detail"]


# ------------------------------------------------------------------------ the agent


async def test_turning_on_installs_the_agent(admin_client, fake_tl, remote, jobs):
    await _configure()
    host_id = await _host()
    resp = await admin_client.put(f"/api/v1/hosts/{host_id}/log-agent", json={"enabled": True})
    assert resp.status_code == 202, resp.text
    assert resp.json()["log_agent"]["status"] == "installing"
    await _run(jobs)

    assert fake_tl.registered == [{"name": "plano-docker-01", "key_label": "agent",
                                   "description": "Docker host Plano Docker 01, logs sent by Slipway's agent install"}]
    folder = "/opt/slipway/tideline-agent"
    assert remote.files[f"{folder}/compose.yaml"] == COMPOSE
    assert remote.files[f"{folder}/vector.yaml"] == VECTOR
    env = remote.files[f"{folder}/.env"]
    assert env == f"TIDELINE_URL={URL}\nTIDELINE_KEY=tdl_key1{'x' * 30}\nTIDELINE_HOST=plano-docker-01\n"
    # The key goes over SFTP only, never on a command line.
    assert not any("tdl_key" in c for c in remote.commands)
    assert any(c.endswith("docker compose up -d --remove-orphans") and folder in c for c in remote.commands)
    state = await _state(host_id)
    assert state["enabled"] and state["status"] == "running" and state["source"] == "plano-docker-01"
    assert state["folder"] == folder and state["digest"] and not state.get("error")
    page = await admin_client.get(f"/hosts/{host_id}")
    assert page.status_code == 200 and "Installed just now" in page.text and "plano-docker-01" in page.text


async def test_sync_only_checks_until_something_changes(admin_client, fake_tl, remote, jobs):
    await _configure()
    host_id = await _host()
    await admin_client.put(f"/api/v1/hosts/{host_id}/log-agent", json={"enabled": True})
    await _run(jobs)
    first = await _state(host_id)

    await tideline.sync_all()  # nothing changed, the container runs: no new key, nothing written
    assert len(fake_tl.registered) == 1
    assert (await _state(host_id))["digest"] == first["digest"]

    remote.responses["docker inspect"] = ""  # the container is gone: installed again
    await tideline.sync_all()
    assert len(fake_tl.registered) == 2
    remote.responses["docker inspect"] = "true"

    fake_tl.compose = COMPOSE + "# a new agent\n"  # Tideline serves a new agent: updated
    await tideline.sync_all()
    assert len(fake_tl.registered) == 3
    assert remote.files["/opt/slipway/tideline-agent/compose.yaml"].endswith("# a new agent\n")
    assert (await _state(host_id))["digest"] != first["digest"]


async def test_a_failed_install_is_shown_on_the_host(admin_client, fake_tl, monkeypatch, jobs):
    await _configure()
    host_id = await _host()
    failing = FakeRemote(fail_on="docker compose up")

    @asynccontextmanager
    async def factory(target):
        yield failing

    monkeypatch.setattr(tideline, "open_session", factory)
    await admin_client.put(f"/api/v1/hosts/{host_id}/log-agent", json={"enabled": True})
    await _run(jobs)
    state = await _state(host_id)
    assert state["enabled"] and state["status"] == "failed" and "docker compose up" in state["error"]
    page = await admin_client.get(f"/hosts/{host_id}")
    assert "Failed" in page.text and "Reinstall" in page.text


async def test_turning_off_removes_the_agent(admin_client, fake_tl, remote, jobs):
    await _configure()
    host_id = await _host(root="/mnt/user/appdata")
    await admin_client.put(f"/api/v1/hosts/{host_id}/log-agent", json={"enabled": True})
    await _run(jobs)
    resp = await admin_client.put(f"/api/v1/hosts/{host_id}/log-agent", json={"enabled": False})
    assert resp.status_code == 202 and resp.json()["log_agent"]["status"] == "removing"
    await _run(jobs)
    assert any("docker compose down" in c and "rm -rf /mnt/user/appdata/tideline-agent" in c for c in remote.commands)
    assert await _state(host_id) == {}


async def test_turning_on_needs_tideline_and_a_verified_host(admin_client):
    host_id = await _host(pinned=False)
    resp = await admin_client.put(f"/api/v1/hosts/{host_id}/log-agent", json={"enabled": True})
    assert resp.status_code == 409 and "Integrations" in resp.json()["detail"]
    await _configure()
    resp = await admin_client.put(f"/api/v1/hosts/{host_id}/log-agent", json={"enabled": True})
    assert resp.status_code == 409 and "Verify" in resp.json()["detail"]


# ------------------------------------------------------------------------ names and links


def test_the_agent_never_lives_in_unraids_ram():
    assert tideline.agent_dir(Host(deploy_root="/opt/slipway", os_info="Ubuntu 26.04.1 LTS")) == "/opt/slipway/tideline-agent"
    assert tideline.agent_dir(Host(deploy_root="/opt/slipway", os_info="Unraid 7.4.1")) == \
        "/mnt/user/appdata/tideline-agent"
    assert tideline.agent_dir(Host(deploy_root="/mnt/cache/apps", os_info="Unraid 7.4.1")) == \
        "/mnt/cache/apps/tideline-agent"
    assert tideline.agent_dir(Host(deploy_root="/mnt2", os_info="Unraid 7.4.1")) == "/mnt/user/appdata/tideline-agent"


def test_source_names_follow_tidelines_rule():
    assert tideline.source_name(Host(name="hsl-plano-docker-01")) == "hsl-plano-docker-01"
    assert tideline.source_name(Host(name="Plano Tower")) == "plano-tower"
    assert tideline.source_name(Host(name="--")) == "host"


async def test_instance_page_links_to_its_logs(admin_client):
    await _configure()
    host_id = await _host(name="hsl-plano-docker-01")
    async with get_sessionmaker()() as db:
        host = await db.get(Host, host_id)
        host.log_agent = {"enabled": True, "status": "running", "source": "hsl-plano-docker-01"}
        repo = Repository(github_id=7, full_name="acme/tideline", owner="acme", name="tideline",
                          html_url="https://github.com/acme/tideline", detected_config={})
        compose = Instance(name="tideline-prod", slug="tideline-prod", branch="main", host_id=host_id,
                           repository=repo, build_source="compose", status="running")
        single = Instance(name="web", slug="web", branch="main", host_id=host_id, repository=repo,
                          build_source="dockerfile", status="running")
        db.add_all([compose, single])
        await db.commit()
        ids = compose.id, single.id
    page = await admin_client.get(f"/instances/{ids[0]}")
    assert f'href="{URL}/?source=hsl-plano-docker-01&amp;app=slipway-tideline-prod"' in page.text
    page = await admin_client.get(f"/instances/{ids[1]}")
    assert f'href="{URL}/?source=hsl-plano-docker-01&amp;app=slipway-web"' in page.text
    page = await admin_client.get(f"/hosts/{host_id}")
    assert "Open logs" in page.text and "Sending" in page.text


async def test_no_logs_link_without_the_agent(admin_client):
    await _configure()
    host_id = await _host()
    async with get_sessionmaker()() as db:
        inst = Instance(name="web", slug="web", branch="main", host_id=host_id, build_source="image",
                        image="nginx:1", status="running")
        db.add(inst)
        await db.commit()
    page = await admin_client.get(f"/instances/{inst.id}")
    assert "tideline.example.com" not in page.text
    page = await admin_client.get(f"/hosts/{host_id}")
    assert "Send logs to Tideline" in page.text

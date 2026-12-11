"""Compose instances' own volume mappings: the extra compose file, the deploy that passes it, and the API."""

from __future__ import annotations

import json
import subprocess

import pytest
from sqlalchemy import text, update

from slipway.db.session import get_sessionmaker
from slipway.models import Deployment, Host, Instance, Repository
from slipway.services import deployer
from tests.test_deployer import SHA, FakeGitHub, FakeRemote, _connect, _instance, _seed
from tests.test_ports import _docker_compose

SHARED = "/opt/slipway/web-prod/shared"
CONFIG = {"services": {"web": {"image": "nginx"}, "db": {"image": "postgres"}},
          "volumes": {"data": {"name": "slipway-web-prod_data"}}}


def test_volumes_file_binds_paths_and_names_volumes():
    mappings = [
        {"service": "web", "source": "/mnt/user/media", "target": "/media"},
        {"service": "web", "source": "photos", "target": "/photos"},  # a share the host already has
        {"service": "db", "source": "scratch", "target": "/scratch"},  # new: created under this name
        {"service": "db", "source": "data", "target": "/extra"},  # the compose file's own volume
    ]
    doc = json.loads(deployer.compose_volumes_file(mappings, ["web", "db"], ["data"], ["photos"]))
    assert doc["services"] == {"web": {"volumes": ["/mnt/user/media:/media", "photos:/photos"]},
                               "db": {"volumes": ["scratch:/scratch", "data:/extra"]}}
    assert doc["volumes"] == {"photos": {"name": "photos", "external": True}, "scratch": {"name": "scratch"}}


def test_volumes_file_names_a_missing_service():
    with pytest.raises(deployer.DeployError, match=r"no service named worker .*\(its services: db, web\)"):
        deployer.compose_volumes_file([{"service": "worker", "source": "/x", "target": "/x"}], ["web", "db"], [], [])


def test_compose_commands_pass_the_volumes_file_before_the_ports():
    inst = _instance(build_source="compose", compose_file="compose.yaml")
    _, _, up = deployer.build_commands(inst, "/r", SHA, override=f"{SHARED}/compose.ports.yml",
                                       volumes=f"{SHARED}/compose.volumes.yml")
    assert f"-f compose.yaml -f {SHARED}/compose.volumes.yml -f {SHARED}/compose.ports.yml up -d" in up
    # A resolved file already holds the mappings.
    _, _, up = deployer.build_commands(inst, "/r", SHA, resolved=f"{SHARED}/compose.resolved.json",
                                       volumes=f"{SHARED}/compose.volumes.yml")
    assert "compose.volumes.yml" not in up
    # Start, stop and restart don't create containers.
    assert "compose.volumes.yml" not in deployer.control_command(inst, "restart")


@pytest.mark.skipif(not _docker_compose(), reason="needs docker compose")
def test_real_compose_adds_the_mappings(tmp_path):
    (tmp_path / "compose.yml").write_text(
        "services:\n  web:\n    image: nginx\n    volumes: ['data:/var/lib/web']\n  db:\n    image: postgres\n"
        "volumes:\n  data:\n")
    mappings = [{"service": "web", "source": str(tmp_path / "media"), "target": "/media"},
                {"service": "web", "source": "photos", "target": "/photos"},
                {"service": "db", "source": "data", "target": "/extra"}]
    (tmp_path / "volumes.yml").write_text(deployer.compose_volumes_file(mappings, ["web", "db"], ["data"], ["photos"]))
    out = subprocess.run(["docker", "compose", "-p", "t", "-f", "compose.yml", "-f", "volumes.yml", "config",
                          "--format", "json"], cwd=tmp_path, capture_output=True, text=True, check=True).stdout
    config = json.loads(out)
    web = {(v["source"], v["target"]) for v in config["services"]["web"]["volumes"]}
    assert web == {("data", "/var/lib/web"), (str(tmp_path / "media"), "/media"), ("photos", "/photos")}
    assert {(v["source"], v["target"]) for v in config["services"]["db"]["volumes"]} == {("data", "/extra")}
    assert config["volumes"]["data"]["name"] == "t_data"  # the compose file's own volume is unchanged
    assert config["volumes"]["photos"] == {"name": "photos", "external": True}


# ------------------------------------------------------------------- the pipeline


async def _compose_seed(**fields) -> object:
    dep_id = await _seed({})
    async with get_sessionmaker()() as db:
        await db.execute(text("UPDATE instances SET build_source = 'compose', compose_file = 'compose.yml', ports = '[]'"))
        if fields:
            await db.execute(update(Instance).values(**fields))
        await db.commit()
    return dep_id


def _remote(*, volumes_present: str = "") -> FakeRemote:
    return FakeRemote(responses={" config --format json": json.dumps(CONFIG), "docker volume inspect": volumes_present})


async def test_compose_deploy_mounts_the_extra_volumes():
    mappings = [{"service": "web", "source": "/mnt/user/media", "target": "/media"},
                {"service": "web", "source": "photos", "target": "/photos"}]
    dep_id = await _compose_seed(volumes=mappings)
    remote = _remote(volumes_present="photos\n")
    await deployer.run_deployment(dep_id, connect=_connect(remote), github=FakeGitHub)
    async with get_sessionmaker()() as db:
        dep = await db.get(Deployment, dep_id)
    assert dep.status == "succeeded", dep.log
    assert "Mounting /mnt/user/media at /media in web" in dep.log
    written = json.loads(remote.files[f"{SHARED}/compose.volumes.yml"])
    assert written["services"]["web"]["volumes"] == ["/mnt/user/media:/media", "photos:/photos"]
    assert written["volumes"] == {"photos": {"name": "photos", "external": True}}
    up = next(c for c in remote.commands if " up -d --build" in c)
    assert f"-f compose.yml -f {SHARED}/compose.volumes.yml up -d" in up
    build = next(c for c in remote.commands if c.endswith(" build"))
    assert "compose.volumes.yml" in build


async def test_compose_deploy_without_mappings_leaves_the_commands_as_they_were():
    dep_id = await _compose_seed()
    remote = _remote()
    await deployer.run_deployment(dep_id, connect=_connect(remote), github=FakeGitHub)
    async with get_sessionmaker()() as db:
        dep = await db.get(Deployment, dep_id)
    assert dep.status == "succeeded", dep.log
    assert not any("compose.volumes.yml" in c or "docker volume inspect" in c for c in remote.commands)


async def test_compose_deploy_stops_on_an_unknown_service():
    dep_id = await _compose_seed(volumes=[{"service": "worker", "source": "/x", "target": "/x"}])
    remote = _remote()
    await deployer.run_deployment(dep_id, connect=_connect(remote), github=FakeGitHub)
    async with get_sessionmaker()() as db:
        dep = await db.get(Deployment, dep_id)
    assert dep.status == "failed"
    assert "no service named worker" in dep.error
    assert not any(" up -d" in c for c in remote.commands)


# ------------------------------------------------------------------------ the API


async def _repo_and_host() -> tuple[str, str]:
    async with get_sessionmaker()() as db:
        host = Host(name="h1", hostname="10.0.0.9", username="deploy", host_key="ssh-ed25519 AAAA", metrics={})
        repo = Repository(github_id=7, full_name="acme/app", owner="acme", name="app",
                          html_url="https://github.com/acme/app", detected_config={})
        db.add_all([host, repo])
        await db.commit()
        return str(repo.id), str(host.id)


async def test_api_stores_compose_volumes(admin_client):
    repo_id, host_id = await _repo_and_host()
    vol = {"service": "web", "source": "/mnt/user/media", "target": "/media"}
    body = {"name": "app", "repository_id": repo_id, "host_id": host_id, "branch": "main",
            "build_source": "compose", "deploy": False}
    r = await admin_client.post("/api/v1/instances", json={**body, "volumes": [{**vol, "service": ""}]})
    assert r.status_code == 422 and "Name the compose service" in r.text
    r = await admin_client.post("/api/v1/instances", json={**body, "volumes": [vol]})
    assert r.status_code == 201, r.text
    assert r.json()["volumes"] == [vol]
    inst_id = r.json()["id"]
    r = await admin_client.patch(f"/api/v1/instances/{inst_id}", json={"volumes": [vol, {**vol, "source": "/other"}]})
    assert r.status_code == 422 and "/media is mounted twice in web" in r.text
    r = await admin_client.patch(f"/api/v1/instances/{inst_id}", json={"volumes": [vol, {**vol, "service": "db"}]})
    assert r.status_code == 200, r.text
    assert len(r.json()["volumes"]) == 2
    r = await admin_client.patch(f"/api/v1/instances/{inst_id}", json={"volumes": [{**vol, "service": "bad name"}]})
    assert r.status_code == 422
    page = await admin_client.get(f"/instances/{inst_id}")
    assert "web /mnt/user/media → /media" in page.text
    form = await admin_client.get(f"/instances/{inst_id}/edit")
    assert 'id="compose-vol-rep"' in form.text and 'value="/mnt/user/media"' in form.text


async def test_api_keeps_service_out_of_other_modes(admin_client):
    repo_id, host_id = await _repo_and_host()
    body = {"name": "app", "repository_id": repo_id, "host_id": host_id, "branch": "main", "deploy": False}
    vol = {"source": "/srv/app", "target": "/data"}
    r = await admin_client.post("/api/v1/instances", json={**body, "volumes": [{**vol, "service": "web"}]})
    assert r.status_code == 422 and "Only compose instances" in r.text
    r = await admin_client.post("/api/v1/instances", json={**body, "build_source": "app", "volumes": [vol]})
    assert r.status_code == 422 and "slipway.yml declares" in r.text
    r = await admin_client.post("/api/v1/instances", json={**body, "volumes": [vol]})
    assert r.status_code == 201, r.text
    assert r.json()["volumes"] == [vol]  # stored as before, with no service key

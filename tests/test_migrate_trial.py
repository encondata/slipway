"""Trial runs of a migration, the verify step, and migrating claimed instances Slipway has not deployed yet."""

from __future__ import annotations

import json
import re
import uuid

import pytest

from slipway.db.session import get_sessionmaker
from slipway.models import Deployment, Instance
from slipway.services import deployer, migrate, ssh
from tests.test_deployer import SHA, FakeGitHub
from tests.test_migrate import (
    NEW_MOUNTS,
    Remote,
    _api_client,
    _connect,
    _get,
    _index,
    _seed,
    source_remote,
)

SOLO = "c" * 64


@pytest.fixture(autouse=True)
def _no_settle(monkeypatch):
    monkeypatch.setattr(migrate, "SETTLE_SECONDS", 0)

TRIAL = {"trial": True, "keep": False, "prev_status": "running"}


def _writes(commands: list[str]) -> list[str]:
    """Commands that would change anything on a host (the source of a trial must have none)."""
    words = ("docker stop", "docker start", "docker rm", "volume create", "volume rm", "mkdir", "rm -rf", "rmdir",
             "compose -p", "docker build", "docker run -d", "-xpf", "ln -sfn")
    return [c for c in commands if any(w in c for w in words) and not c.startswith("PIPE ")]


async def _seed_trial(keep: bool = False, **kw):
    dep_id, inst_id, src_id, dst_id = await _seed(migration_extra={**TRIAL, "keep": keep}, **kw)
    async with get_sessionmaker()() as db:
        dep = await db.get(Deployment, dep_id)
        dep.steps = deployer.migrate_steps(await db.get(Instance, inst_id), trial=True)
        await db.commit()
    return dep_id, inst_id, src_id, dst_id


# ----------------------------------------------------------------------- trial run


async def test_a_trial_run_leaves_the_old_host_and_the_instance_as_they_were():
    dep_id, inst_id, src_id, _ = await _seed_trial(port_overrides=[{"service": "web", "container": 80, "host": 8081}])
    before = await _get(Instance, inst_id)
    src, dst = source_remote(), Remote()
    await deployer.run_deployment(dep_id, connect=_connect({"10.0.0.1": src, "10.0.0.2": dst}), github=FakeGitHub)

    dep, inst = await _get(Deployment, dep_id), await _get(Instance, inst_id)
    assert dep.status == "succeeded", dep.log
    assert [s["key"] for s in dep.steps] == ["migrate_check", "migrate_copy", "resolve", "source", "upload", "settings",
                                             "ports", "build", "start", "finish", "migrate_verify", "migrate_trial_end"]
    # The instance: same host, status, commit and ports; nothing left on record.
    assert inst.host_id == src_id and inst.status == "running" and inst.current_commit_sha == SHA
    assert inst.ports == before.ports and inst.port_overrides == before.port_overrides
    assert inst.migrated_from is None and inst.migration_trial is None
    # The old host was only read: no stop, no start, nothing written.
    assert _writes(src.commands) == []
    assert any(c.startswith("PIPE ") for c in src.commands)
    # On the new host: copied, built, checked, then removed again.
    assert any("docker build" in c for c in dst.commands)
    assert _index(dst.commands, ".State.Status") < _index(dst.commands, "docker volume rm slipway-web-prod_data")
    assert any("cd /srv/slipway/web-prod" in c and "rmdir" in c for c in dst.commands)
    assert "Trial run succeeded" in dep.log and "The trial copy was removed" in dep.log
    assert "Switch to the new host" not in dep.log and "Update Switchyard" not in dep.log


async def test_a_kept_trial_copy_is_recorded_and_removed_from_the_instance_page(client, monkeypatch):
    dep_id, inst_id, src_id, dst_id = await _seed_trial(keep=True)
    src, dst = source_remote(), Remote()
    await deployer.run_deployment(dep_id, connect=_connect({"10.0.0.1": src, "10.0.0.2": dst}), github=FakeGitHub)
    dep, inst = await _get(Deployment, dep_id), await _get(Instance, inst_id)
    assert dep.status == "succeeded", dep.log
    trial = inst.migration_trial
    assert trial["state"] == "kept" and trial["host_id"] == str(dst_id) and trial["dir"] == "/srv/slipway/web-prod"
    assert trial["folder"] and trial["containers"] and trial["commit"] == SHA
    assert trial["volumes"] == ["slipway-web-prod_data"]
    assert trial["binds"] == [{"path": "/srv/web/uploads", "empty_dir": False}]
    assert trial["ports"] == [{"host": 8080, "container": 3000, "protocol": "tcp"}]
    assert not any("docker volume rm" in c for c in dst.commands)  # still there to look at
    assert inst.host_id == src_id and _writes(src.commands) == []

    # The page says so; a real migration is refused until it is removed.
    await _api_client(client)
    page = await client.get(f"/instances/{inst_id}")
    assert "A trial copy runs on new" in page.text and "trial-copy/remove" in page.text
    r = await client.post(f"/api/v1/instances/{inst_id}/migrate", json={"host_id": str(dst_id)})
    assert r.status_code == 409 and "trial copy of web is on new" in r.json()["detail"]

    removal = Remote()
    monkeypatch.setattr(ssh, "open_session", _connect({"10.0.0.2": removal}))
    r = await client.post(f"/api/v1/instances/{inst_id}/trial-copy/remove")
    assert r.status_code == 200, r.text
    assert (await _get(Instance, inst_id)).migration_trial is None
    assert any("label=slipway.instance=" in c and "docker rm -f" in c for c in removal.commands)
    folder = next(c for c in removal.commands if "rmdir" in c)
    assert f"= {inst_id}" in folder and "/srv/slipway/web-prod/.slipway-instance" in folder  # only its own folder
    assert "docker volume rm slipway-web-prod_data >/dev/null" in removal.commands
    assert any("rm -rf -- /r/uploads" in c and "-v /srv/web:/r" in c for c in removal.commands)


async def test_a_trial_whose_containers_crash_fails_and_is_removed():
    dep_id, inst_id, src_id, _ = await _seed_trial(keep=True)
    src = source_remote()
    dst = Remote(responses={".State.Status": "/slipway-web-prod\trestarting\t1\t4\n"})
    await deployer.run_deployment(dep_id, connect=_connect({"10.0.0.1": src, "10.0.0.2": dst}), github=FakeGitHub)
    dep, inst = await _get(Deployment, dep_id), await _get(Instance, inst_id)
    assert dep.status == "failed" and "slipway-web-prod keeps restarting" in dep.error
    assert "web kept running on old; nothing there was changed" in dep.log
    assert inst.status == "running" and inst.host_id == src_id and inst.migration_trial is None
    assert "docker volume rm slipway-web-prod_data >/dev/null" in dst.commands
    assert _writes(src.commands) == []


async def test_a_trial_that_cannot_clean_up_keeps_its_record():
    dep_id, inst_id, _, _ = await _seed_trial()
    src = source_remote()
    dst = Remote(responses={".State.Status": "", "docker volume rm": lambda r, c: (_ for _ in ()).throw(
        ssh.CommandFailed(c, 1, "volume is in use"))})
    await deployer.run_deployment(dep_id, connect=_connect({"10.0.0.1": src, "10.0.0.2": dst}), github=FakeGitHub)
    dep, inst = await _get(Deployment, dep_id), await _get(Instance, inst_id)
    assert dep.status == "failed" and "no container of the instance is there" in dep.error
    assert inst.migration_trial["state"] == "left" and "volume slipway-web-prod_data" in inst.migration_trial["warning"]
    assert inst.status == "running"


async def test_a_restart_during_a_trial_puts_the_status_back():
    dep_id, inst_id, _, _ = await _seed_trial()
    async with get_sessionmaker()() as db:
        dep = await db.get(Deployment, dep_id)
        dep.status, dep.started_at = "running", deployer.utcnow()
        (await db.get(Instance, inst_id)).status = "deploying"
        await db.commit()
    await deployer.runner.recover_interrupted()
    dep, inst = await _get(Deployment, dep_id), await _get(Instance, inst_id)
    assert dep.status == "failed" and "during a trial run. web was not touched on old" in dep.error
    assert inst.status == "running"


async def test_api_queues_a_trial_run(client, monkeypatch):
    dep_id, inst_id, _, dst_id = await _seed()
    async with get_sessionmaker()() as db:
        await db.delete(await db.get(Deployment, dep_id))
        await db.commit()
    monkeypatch.setattr(deployer.runner, "submit", lambda dep, keys: None)
    await _api_client(client)
    r = await client.post(f"/api/v1/instances/{inst_id}/migrate", json={"host_id": str(dst_id), "trial": True, "keep": True})
    assert r.status_code == 202, r.text
    body = r.json()
    m = body["options"]["migration"]
    assert m["trial"] is True and m["keep"] is True and m["prev_status"] == "running"
    assert [s["key"] for s in body["steps"]][:2] == ["migrate_check", "migrate_copy"]
    assert body["steps"][-1]["key"] == "migrate_trial_end"
    page = await client.get(f"/deployments/{body['id']}")
    assert page.status_code == 200 and "Trial run" in page.text


# ------------------------------------------------------------------- verify step


def test_verify_problems():
    vol = migrate.Item("volume:data", "volume", "data")
    uploads = migrate.Item("bind:/srv/up", "bind", "/srv/up")
    ok, seen = migrate.verify_problems("/web\trunning\t0\t0\n/init\texited\t0\t0\n",
                                       "volume\tdata\t/x\nbind\t\t/srv\n", [vol, uploads])
    assert ok == [] and seen == ["web: running", "init: exited, exit code 0"]
    problems, _ = migrate.verify_problems("/web\texited\t137\t0\n", "bind\t\t/opt/slipway/x/releases/a/up\n",
                                          [vol, uploads])
    assert "web stopped with exit code 137" in problems and "none of its containers is running" in problems
    assert "no container mounts volume data, which was copied" in problems
    assert any(p.startswith("no container mounts /srv/up") and "relative path" in p for p in problems)


async def test_a_migration_whose_new_containers_miss_the_data_is_undone():
    dep_id, inst_id, src_id, _ = await _seed()
    src = source_remote()
    # The compose file mounts ./uploads: the new container mounts a folder of the release, not the copied path.
    dst = Remote(responses={"range .Mounts": NEW_MOUNTS.replace("/srv/web/uploads",
                                                                "/srv/slipway/web-prod/releases/x/uploads")})
    await deployer.run_deployment(dep_id, connect=_connect({"10.0.0.1": src, "10.0.0.2": dst}), github=FakeGitHub)
    dep, inst = await _get(Deployment, dep_id), await _get(Instance, inst_id)
    assert dep.status == "failed" and "no container mounts /srv/web/uploads" in dep.error
    assert inst.host_id == src_id and inst.status == "running" and inst.migrated_from is None
    assert _index(src.commands, "docker stop") < _index(src.commands, "docker start")
    steps = {s["key"]: s["status"] for s in dep.steps}
    assert steps["migrate_verify"] == "failed" and steps["migrate_switch"] == "pending"


async def test_the_plan_refuses_a_new_host_that_runs_the_same_compose_project():
    _, inst_id, _, dst_id = await _seed()
    dst = Remote(responses={"docker version --format .": "project\n"})
    plan = await migrate.build_plan(await _get(Instance, inst_id), await _get(migrate.Host, dst_id), None,
                                    source_remote(), dst)
    assert any("already has containers of the compose project slipway-web-prod" in p for p in plan.problems)
    check = next(c for c in dst.commands if "docker version --format ." in c)
    assert "label=com.docker.compose.project=slipway-web-prod" in check


# -------------------------------------------------------------- claimed instances


CLAIM = {"kind": "compose", "name": "shop", "working_dir": "/home/me/shop", "replaced": False,
         "containers": ["shop-web-1"]}
SHOP_MOUNTS = "volume\tshop_db\t/var/lib/docker/volumes/shop_db/_data\nbind\t\t/home/me/shop/uploads\n"


def _shop_source() -> Remote:
    return source_remote(responses={
        "range .Mounts": SHOP_MOUNTS,
        "docker volume inspect -f '{{.Name}}": 'shop_db\tlocal\tnull\t{"com.docker.compose.project":"shop"}\n',
        "elif [ -f /m/$i ]": "0 dir\n1 dir\n",
        "du -sk": "0 512\n1 64\n",
        "[ -d /opt/slipway/web-prod/shared ]": "",
    })


def _shop_target(**responses) -> Remote:
    config = {"services": {"web": {"ports": [{"target": 80, "published": "8080", "protocol": "tcp"}]}}}
    return Remote(responses={
        " config --format json": json.dumps(config),
        ".State.Status": "/shop-web-1\trunning\t0\t0\n",
        "range .Mounts": SHOP_MOUNTS,
        **responses,
    })


async def _seed_shop(**extra):
    return await _seed(build_source="compose", compose_file="docker-compose.yml", compose_project_name="shop",
                       current_commit_sha=None, ports=[], claim=dict(CLAIM), **extra)


async def test_a_claimed_compose_project_migrates_without_a_deploy_on_its_host():
    dep_id, inst_id, src_id, dst_id = await _seed_shop()
    src, dst = _shop_source(), _shop_target()
    FakeGitHub.calls = []
    await deployer.run_deployment(dep_id, connect=_connect({"10.0.0.1": src, "10.0.0.2": dst}), github=FakeGitHub)
    dep, inst = await _get(Deployment, dep_id), await _get(Instance, inst_id)
    assert dep.status == "succeeded", dep.log
    assert "commit 42@main" in FakeGitHub.calls  # Slipway's first build: the branch's newest commit
    assert "Slipway has not deployed web yet" in dep.log
    # On the old host: only stopped by its project name, never built or redeployed there.
    assert "cd / && docker compose -p shop stop" in src.commands
    assert not any(" up -d" in c or "docker build" in c for c in src.commands)
    # On the new host: the volume keeps its name, the project its name.
    assert any("docker volume create" in c and "shop_db" in c for c in dst.commands)
    assert any(" up -d --build" in c and "docker compose -p shop " in c for c in dst.commands)
    # The claim is settled by the switch, and the old copy remembers the claimed project.
    assert inst.host_id == dst_id and inst.current_commit_sha == SHA and inst.status == "running"
    assert inst.claim["replaced"] is True and inst.claim["replaced_by"] == "migration"
    assert inst.migrated_from["claimed"]["working_dir"] == "/home/me/shop"
    assert inst.migrated_from["volumes"] == ["shop_db"] and inst.migrated_from["binds"] == ["/home/me/shop/uploads"]


async def test_a_failed_claimed_migration_leaves_the_claim_and_starts_the_project_again():
    dep_id, inst_id, src_id, _ = await _seed_shop()
    src, dst = _shop_source(), _shop_target(**{".State.Status": "/shop-web-1\texited\t1\t0\n"})
    await deployer.run_deployment(dep_id, connect=_connect({"10.0.0.1": src, "10.0.0.2": dst}), github=FakeGitHub)
    dep, inst = await _get(Deployment, dep_id), await _get(Instance, inst_id)
    assert dep.status == "failed" and "shop-web-1 stopped with exit code 1" in dep.error
    assert inst.host_id == src_id and inst.claim_pending and inst.status == "running"
    assert "cd / && docker compose -p shop start" in src.commands
    # The undo never removes volumes on the old host, nor anything in the project's directory.
    assert not any(re.search(r"volume rm|docker rm|(?<![-\w])rm -", c) for c in src.commands)


async def test_a_claimed_migration_deploys_the_commit_its_trial_run_checked(client, monkeypatch):
    dep_id, inst_id, _, dst_id = await _seed_shop()
    trial_sha = "f" * 40
    async with get_sessionmaker()() as db:
        dep = await db.get(Deployment, dep_id)
        dep.status, dep.commit_sha = "succeeded", trial_sha
        dep.options = {"migration": {**dep.options["migration"], **TRIAL}}
        await db.commit()
    monkeypatch.setattr(deployer.runner, "submit", lambda dep, keys: None)
    monkeypatch.setattr(ssh, "open_session", _connect({"10.0.0.1": _shop_source(), "10.0.0.2": _shop_target()}))
    await _api_client(client)
    r = await client.post(f"/api/v1/instances/{inst_id}/migrate/check", json={"host_id": str(dst_id)})
    assert r.status_code == 200, r.text
    assert r.json()["claimed"] is True and r.json()["commit"] == trial_sha
    assert any("the one the last trial run used" in n for n in r.json()["notes"])
    r = await client.post(f"/api/v1/instances/{inst_id}/migrate", json={"host_id": str(dst_id)})
    assert r.status_code == 202, r.text
    assert r.json()["options"]["migration"]["commit"] == trial_sha and r.json()["commit_sha"] == trial_sha


async def test_a_claimed_instance_without_a_trial_is_told_to_run_one(client, monkeypatch):
    dep_id, inst_id, _, dst_id = await _seed_shop()
    async with get_sessionmaker()() as db:
        await db.delete(await db.get(Deployment, dep_id))
        await db.commit()
    monkeypatch.setattr(ssh, "open_session", _connect({"10.0.0.1": _shop_source(), "10.0.0.2": _shop_target()}))
    await _api_client(client)
    r = await client.post(f"/api/v1/instances/{inst_id}/migrate/check", json={"host_id": str(dst_id)})
    assert r.status_code == 200, r.text
    assert r.json()["notes"][0].startswith("No trial run to new has succeeded yet")
    item = next(i for i in r.json()["items"] if i["id"] == "bind:/home/me/shop/uploads")
    assert item["copy"] and "relative path" in item["note"]
    page = await client.get(f"/instances/{inst_id}")
    assert "migrate-dialog" in page.text and "data-migrate-trial" in page.text


async def test_a_migration_does_not_lock_a_claims_repository_paths(client):
    dep_id, inst_id, _, _ = await _seed_shop()
    async with get_sessionmaker()() as db:
        dep = await db.get(Deployment, dep_id)
        dep.status, dep.started_at = "failed", deployer.utcnow()
        await db.commit()
    await _api_client(client)
    r = await client.patch(f"/api/v1/instances/{inst_id}", json={"compose_file": "deploy/compose.yml"})
    assert r.status_code == 200, r.text
    assert (await _get(Instance, inst_id)).compose_file == "deploy/compose.yml"


async def test_remove_old_copy_removes_a_claimed_container_by_its_id():
    _, inst_id, src_id, dst_id = await _seed()
    async with get_sessionmaker()() as db:
        inst = await db.get(Instance, inst_id)
        inst.host_id = dst_id
        inst.claim = {"kind": "container", "name": "blog", "container_id": SOLO, "replaced": True}
        inst.migrated_from = {"host_id": str(src_id), "host_name": "old", "dir": "/opt/slipway/web-prod",
                              "volumes": ["blog_data"], "binds": [],
                              "claimed": {"kind": "container", "container_id": SOLO, "container_name": "blog"}}
        await db.commit()
    old = Remote()
    await migrate.remove_old_copy(inst_id, connect=_connect({"10.0.0.1": old}))
    rm = _index(old.commands, f"docker rm -f {SOLO}")
    assert rm < _index(old.commands, "docker volume rm blog_data")  # a volume in use can't be removed
    assert f"docker rm -f -v {SOLO}" not in old.commands[rm]


def test_the_claimed_container_is_found_by_id_for_the_plan():
    inst = Instance(id=uuid.uuid4(), name="blog", slug="blog", branch="main", build_source="dockerfile",
                    claim={"kind": "container", "container_id": SOLO, "replaced": False})
    assert f"--filter id={SOLO}" in migrate.mounts_command(inst)
    inst.claim = {**inst.claim, "replaced": True}
    assert "--filter id=" not in migrate.mounts_command(inst)

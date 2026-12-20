"""Moving Slipway itself to another host (slipway/services/self_move.py).

Both hosts are fakes. Command tests use only temporary files and a local Git origin.
"""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import shutil
import subprocess
import uuid
from contextlib import asynccontextmanager

import pytest
from sqlalchemy import select

from slipway.db.session import get_sessionmaker
from slipway.models import AppSetting, AuditEvent, Deployment, Host, Instance, Repository
from slipway.services import jobs, self_move, ssh, updates
from tests.conftest import login, make_user

CID = "0123456789ab"
CONTAINER = CID + "cd" * 26
SOURCE_DIR = "/mnt/user/slipway"
COMMIT = "a" * 40
ORIGIN = "https://github.com/encondata/slipway.git"
HOME = "/home/deploy"


class FakeHost:
    """One host: answers by the first matching rule, records every command."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.commands: list[str] = []
        self.inputs: list[str] = []
        self.answers: list[tuple[str, int, str]] = []

    def answer(self, needle: str, status: int = 0, out: str = "") -> None:
        self.answers.insert(0, (needle, status, out))

    async def run(self, command, *, check=True, on_line=None, timeout=None, input=None, scrub=None):
        self.commands.append(command)
        if input is not None:
            self.inputs.append(input)
        for needle, status, out in self.answers:
            if needle in command:
                if callable(out):
                    out = out(command)
                if on_line is not None:
                    for line in out.splitlines():
                        await on_line(line)
                if check and status != 0:
                    raise ssh.CommandFailed(command, status, out)
                return status, out
        return 0, ""

    async def pipe_to(self, target, read_command, write_command, *, on_progress=None, idle_timeout=None):
        self.commands.append(f"PIPE-READ {read_command}")
        target.commands.append(f"PIPE-WRITE {write_command}")
        for needle, status, out in target.answers:
            if needle in write_command and status != 0:
                raise ssh.CommandFailed(write_command, status, out)
        if on_progress is not None:
            await on_progress(1024)
        return 4096


def source_info(command: str) -> str:
    seps = [t for t in shlex.split(command.replace(";", " ; ")) if t.startswith("::slipway-")]
    sep = seps[0]
    return "\n".join(["", sep, ORIGIN, sep, "", sep, "8000", sep, "", sep, "yes", sep, "52428800"])


class Hosts:
    def __init__(self) -> None:
        self.source = FakeHost("tower")
        self.target = FakeHost("ubuntu")
        labels = {"com.docker.compose.project": "slipway", "com.docker.compose.service": "slipway",
                  "com.docker.compose.project.working_dir": SOURCE_DIR}
        self.source.answer("docker inspect --format", 0, f"{CONTAINER}\n{json.dumps(labels)}")
        self.source.answer("git remote get-url origin", 0, source_info)
        self.source.answer("du -sk /f", 0, "20480\t/f")
        self.target.answer('printf "%s" "$HOME"', 0, HOME)
        self.target.answer("command -v git", 0, "git=1\ndocker=1\ncompose=1\ndir=absent\nwritable=1\nfree=104857600\ngithub=1")
        self.target.answer("docker inspect --format", 0, "healthy 0 running")
        self.by_host: dict[str, FakeHost] = {}

    def factory(self):
        @asynccontextmanager
        async def connect(target):
            yield self.source if target.hostname == "10.0.0.2" else self.target
        return connect


@pytest.fixture
def hosts(monkeypatch):
    fake = Hosts()
    monkeypatch.setattr(self_move, "connect", fake.factory())
    monkeypatch.setattr(updates, "in_docker", lambda: True)
    monkeypatch.setattr(updates, "container_id", lambda: CID)
    monkeypatch.setattr(self_move, "SETTLE", 0)
    monkeypatch.setattr(self_move, "HEALTH_POLL", 0)
    monkeypatch.setattr(self_move, "FLUSH_EVERY", 0)
    monkeypatch.setenv("SLIPWAY_COMMIT", COMMIT)
    monkeypatch.setenv("SLIPWAY_BRANCH", "main")
    yield fake
    self_move._frozen_reason = None
    self_move._task = None
    self_move._loop_factories.clear()
    self_move._loop_tasks.clear()


async def _host(name: str, hostname: str, **kw) -> Host:
    async with get_sessionmaker()() as db:
        host = Host(name=name, hostname=hostname, port=22, username=kw.pop("username", "root"), metrics={},
                    auth_method="password", password="pw", host_key="ssh-ed25519 AAAA",
                    host_key_fingerprint=f"SHA256:{name}", **kw)
        db.add(host)
        await db.commit()
        return host


async def _setup() -> tuple[Host, Host]:
    """Tower is Slipway's own server (saved on the Updates page); ubuntu is the host to move to."""
    tower = await _host("tower", "10.0.0.2")
    ubuntu = await _host("ubuntu", "10.0.0.9", username="deploy", deploy_root="/opt/slipway")
    async with get_sessionmaker()() as db:
        db.add(AppSetting(key="updates", value={
            "host_id": str(tower.id), "host_name": "tower", "hostname": "10.0.0.2", "port": 22, "username": "root",
            "host_fingerprint": "SHA256:tower", "dir": SOURCE_DIR, "branch": "main", "runs": [],
        }))
        await db.commit()
    return tower, ubuntu


async def _move_state() -> dict:
    async with get_sessionmaker()() as db:
        row = await db.scalar(select(AppSetting).where(AppSetting.key == "self_move"))
        return row.value if row else {}


async def _events(action: str) -> list[AuditEvent]:
    async with get_sessionmaker()() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.action == action))).all())


async def _wait_for_move() -> None:
    task = self_move._task
    assert task is not None
    await asyncio.wait_for(task, 10)


# ------------------------------------------------------------------------------ check


async def test_check_reads_both_hosts_and_changes_nothing(admin_client, hosts):
    _, ubuntu = await _setup()
    resp = await admin_client.post("/api/v1/updates/move/check", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert plan["dir"] == f"{HOME}/slipway-server"
    assert plan["port"] == 8000 and plan["address"] == "http://10.0.0.9:8000"
    assert plan["commit"] == COMMIT and plan["branch"] == "main"
    assert plan["db_bytes"] == 52428800 and plan["files_kb"] == 20480
    assert plan["source_dir"] == SOURCE_DIR and not plan["override"]
    # Only reads: no clone, build, copy or compose command anywhere.
    for cmd in hosts.source.commands + hosts.target.commands:
        assert "git clone" not in cmd and "compose build" not in cmd and "PIPE" not in cmd and "up -d" not in cmd
    assert (await _move_state()) == {}


@pytest.mark.parametrize("flags, field, words", [
    ("docker=1\ncompose=1\ngit=1\ndir=taken\nwritable=1\ngithub=1", "dir", "isn't empty"),
    ("docker=1\ncompose=1\ngit=1\ndir=absent\nwritable=1\nport=1\ngithub=1", "host_id", "Port 8000 is in use"),
    ("docker=1\ngit=1\ndir=absent\nwritable=1\ngithub=1", "host_id", "Docker Compose v2"),
    ("docker=1\ncompose=1\ngit=1\ndir=absent\ngithub=1", "dir", "can't write"),
    ("docker=1\ncompose=1\ngit=1\ndir=absent\nwritable=1\nproject=1\ngithub=1", "host_id", "compose project named slipway"),
    ("docker=1\ncompose=1\ngit=1\ndir=absent\nwritable=1", "host_id", "can't read the repository"),
    ("docker=1\ncompose=1\ngit=1\ndir=absent\nwritable=1\ngithub=1\nfree=1000", "dir", "MB free"),
])
async def test_check_refusals_on_the_new_host(admin_client, hosts, flags, field, words):
    _, ubuntu = await _setup()
    hosts.target.answer("command -v git", 0, flags)
    resp = await admin_client.post("/api/v1/updates/move/check", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 409, resp.text
    assert words in resp.json()["detail"] and resp.json()["field"] == field


async def test_check_refusals_before_connecting(admin_client, hosts, monkeypatch):
    tower, ubuntu = await _setup()
    resp = await admin_client.post("/api/v1/updates/move/check", json={"host_id": str(tower.id)})
    assert resp.status_code == 409 and "already runs on tower" in resp.json()["detail"]
    resp = await admin_client.post("/api/v1/updates/move/check", json={"host_id": str(ubuntu.id), "dir": "/opt/slipway/x"})
    assert resp.status_code == 409 and "where Slipway deploys instances" in resp.json()["detail"]
    resp = await admin_client.post("/api/v1/updates/move/check", json={"host_id": str(ubuntu.id), "dir": "relative"})
    assert resp.status_code == 422
    monkeypatch.setenv("SLIPWAY_COMMIT", "")
    resp = await admin_client.post("/api/v1/updates/move/check", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 409 and resp.json()["detail"] == updates.MSG_COMMIT_UNKNOWN
    assert hosts.source.commands == [] and hosts.target.commands == []


async def test_check_needs_the_updates_page_set_up(admin_client, hosts):
    ubuntu = await _host("ubuntu", "10.0.0.9")
    resp = await admin_client.post("/api/v1/updates/move/check", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 409 and resp.json()["detail"] == self_move.MSG_NOT_CONFIGURED


async def _instance(host_id: uuid.UUID) -> Instance:
    async with get_sessionmaker()() as db:
        host = await db.get(Host, host_id)
        repo = Repository(github_id=1, full_name="a/b", owner="a", name="b", html_url="https://github.com/a/b", detected_config={})
        inst = Instance(name="b", slug="b", branch="main", host=host, repository=repo, env={}, ports=[], volumes=[])
        db.add(inst)
        await db.commit()
        return inst


async def test_check_refused_while_a_deployment_runs(admin_client, hosts):
    tower, ubuntu = await _setup()
    inst = await _instance(tower.id)
    async with get_sessionmaker()() as db:
        db.add(Deployment(instance_id=inst.id, branch="main", status="running", log=""))
        await db.commit()
    resp = await admin_client.post("/api/v1/updates/move/check", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 409 and resp.json()["detail"] == updates.MSG_DEPLOYMENT_RUNNING


async def test_api_tokens_can_check_but_not_move(admin_client, make_client, hosts):
    _, ubuntu = await _setup()
    raw = (await admin_client.post("/api/v1/tokens", json={"name": "ci"})).json()["token"]
    bot = make_client()
    bot.headers["Authorization"] = f"Bearer {raw}"
    assert (await bot.get("/api/v1/updates/move")).status_code == 200
    resp = await bot.post("/api/v1/updates/move", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 403
    assert (await bot.post("/api/v1/updates/move/release")).status_code == 403


async def test_routes_need_updates_run(client, hosts):
    await make_user("admin@example.com")
    await make_user("dev@example.com", roles=["developer"])
    await login(client, "dev@example.com")
    assert (await client.get("/api/v1/updates/move")).status_code == 403
    assert (await client.post("/api/v1/updates/move/check", json={"host_id": str(uuid.uuid4())})).status_code == 403
    assert (await client.get("/updates/move")).status_code == 403


# -------------------------------------------------------------------------------- run


async def test_a_move_copies_everything_and_stops_this_copy(admin_client, hosts):
    tower, ubuntu = await _setup()
    resp = await admin_client.post("/api/v1/updates/move", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 202, resp.text
    await _wait_for_move()
    state = await _move_state()
    assert state["status"] == "moved", state
    assert state["done"] == list(self_move.STEP_NAMES)
    assert state["address"] == "http://10.0.0.9:8000"
    folder = f"{HOME}/slipway-server"
    target = "\n".join(hosts.target.commands)
    assert f"git clone --quiet -- {ORIGIN} {folder}" in target
    assert f"checkout -q -B main {COMMIT}" in target
    assert f"SLIPWAY_COMMIT={COMMIT} SLIPWAY_BRANCH=main" in target and "docker compose build slipway" in target
    assert "docker compose up -d --wait db" in target
    assert "pg_restore -U slipway -d slipway --exit-on-error --single-transaction" in target
    assert f"{folder}/data/files:/d" in target
    assert "docker compose up -d --no-build slipway" in target
    assert "sed -i '/^SLIPWAY_DATA_DIR=/d; /^SLIPWAY_PORT=/d' .env" in target
    assert "printf 'SLIPWAY_PORT=%s\\n' 8000 >> .env" in target
    source = "\n".join(hosts.source.commands)
    assert "pg_dump -U slipway -d slipway -Fc" in source and f"{SOURCE_DIR}/data/files:/s:ro" in source
    assert f"cat -- {SOURCE_DIR}/.env" in source
    assert "docker compose stop" in source and "setsid nohup" in source
    # The new copy starts with Updates pointing at itself and the move recorded as arrived.
    sql = hosts.target.inputs[-1]
    assert "INSERT INTO app_settings" in sql and "ON CONFLICT (key)" in sql
    assert f'"host_id":"{ubuntu.id}"' in sql and f'"dir":"{folder}"' in sql and '"status":"arrived"' in sql
    # This copy stays frozen: changes are refused and deployments can't start.
    assert self_move.frozen() and "moved to ubuntu" in self_move.frozen()
    resp = await admin_client.post("/api/v1/tokens", json={"name": "late"})
    assert resp.status_code == 503 and "moved to ubuntu" in resp.json()["detail"]
    assert (await admin_client.get("/api/v1/updates/move")).status_code == 200
    assert (await _events("updates.move_started")) and (await _events("updates.moved"))


async def test_a_failed_start_removes_the_new_copy_and_carries_on(admin_client, hosts):
    _, ubuntu = await _setup()
    hosts.target.answer("docker inspect --format", 0, "unhealthy 3 restarting")
    hosts.target.answer("docker compose logs", 0, "alembic: boom")
    resp = await admin_client.post("/api/v1/updates/move", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 202, resp.text
    await _wait_for_move()
    state = await _move_state()
    assert state["status"] == "failed" and "didn't become healthy" in state["message"]
    assert state["step"] == "start" and "start" not in state["done"]
    assert any("alembic: boom" in line for line in state["log"])
    target = "\n".join(hosts.target.commands)
    assert "docker compose down --remove-orphans" in target and "rm -rf -- data/postgres data/files" in target
    assert "find /r -mindepth 1 -delete" not in target
    assert f"rmdir -- {HOME}/slipway-server" in target  # the move made the folder, so it goes too
    assert not any("docker compose stop" in c for c in hosts.source.commands)
    assert self_move.frozen() is None
    assert (await admin_client.post("/api/v1/tokens", json={"name": "ok"})).status_code == 201
    assert await _events("updates.move_failed")


async def test_a_failed_copy_unfreezes_and_keeps_an_empty_folder(admin_client, hosts):
    _, ubuntu = await _setup()
    hosts.target.answer("command -v git", 0, "git=1\ndocker=1\ncompose=1\ndir=empty\nwritable=1\nfree=104857600\ngithub=1")
    hosts.target.answer("pg_restore", 1, "pg_restore: error: could not connect")
    resp = await admin_client.post("/api/v1/updates/move", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 202
    await _wait_for_move()
    state = await _move_state()
    assert state["status"] == "failed" and state["step"] == "database"
    target = "\n".join(hosts.target.commands)
    assert "git rm -qr -- ." in target and f"rmdir -- {HOME}/slipway-server" not in target
    assert "docker compose up -d --no-build slipway" not in target
    assert self_move.frozen() is None


async def test_refused_clone_never_cleans_the_destination(admin_client, hosts):
    _, ubuntu = await _setup()
    hosts.target.answer("git clone", 128, "fatal: destination path already exists and is not an empty directory")
    resp = await admin_client.post("/api/v1/updates/move", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 202
    await _wait_for_move()
    assert (await _move_state())["status"] == "failed"
    assert "git clone" in hosts.target.commands[-1]  # no teardown, removal, or writes
    assert self_move.frozen() is None


@pytest.mark.parametrize("failure", ["launch", "health", "down", "still_running"])
async def test_unconfirmed_shutdown_holds_the_source_across_restarts(admin_client, hosts, monkeypatch, failure):
    _, ubuntu = await _setup()
    run = hosts.target.run
    launched = False

    async def simulate(command, **kwargs):
        nonlocal launched
        if launched and failure == "health":
            raise ssh.SSHError("Lost connection")
        if "docker compose up -d --no-build slipway" in command:
            launched = True
            if failure == "launch":
                raise ssh.SSHError("Timed out waiting for compose up")
        return await run(command, **kwargs)

    monkeypatch.setattr(hosts.target, "run", simulate)
    hosts.target.answer("docker inspect --format", 0, "unhealthy 3 restarting")
    if failure == "down":
        hosts.target.answer("docker compose down", 1, "could not stop target")
    if failure == "still_running":
        hosts.target.answer("remaining=$(docker ps", 1, "container still running")
    resp = await admin_client.post("/api/v1/updates/move", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 202
    await _wait_for_move()
    state = await _move_state()
    assert launched and state["status"] == "interrupted" and state["hold"]
    assert self_move.frozen() and not any("git rm" in cmd for cmd in hosts.target.commands)
    if failure == "launch":
        assert not any("docker compose down" in cmd for cmd in hosts.target.commands)
    self_move._frozen_reason = None
    await self_move.recover()
    assert self_move.frozen()
    assert (await admin_client.post("/api/v1/tokens", json={"name": "blocked"})).status_code == 503
    assert (await admin_client.post("/api/v1/updates/move/release")).status_code == 200
    assert self_move.frozen() is None


async def test_confirmed_shutdown_unfreezes_even_if_files_remain(admin_client, hosts):
    _, ubuntu = await _setup()
    hosts.target.answer("docker inspect --format", 0, "unhealthy 3 restarting")
    hosts.target.answer("git rm -qr", 1, "directory not empty")
    resp = await admin_client.post("/api/v1/updates/move", json={"host_id": str(ubuntu.id)})
    assert resp.status_code == 202
    await _wait_for_move()
    state = await _move_state()
    assert state["status"] == "failed" and self_move.frozen() is None
    assert any("directory not empty" in line for line in state["log"])


async def test_jobs_are_refused_while_moving(hosts):
    tower, _ = await _setup()
    inst = await _instance(tower.id)
    self_move._frozen_reason = "Slipway is moving"
    async with get_sessionmaker()() as db:
        with pytest.raises(jobs.JobRefused) as refused:
            await jobs.queue_job(db, instance=await db.get(Instance, inst.id), user=None)
    assert refused.value.status == 409 and refused.value.text == "Slipway is moving"


async def test_jobs_are_refused_while_the_new_host_is_prepared(hosts):
    tower, _ = await _setup()
    inst = await _instance(tower.id)
    gate = asyncio.Event()
    self_move._task = asyncio.create_task(gate.wait())
    try:
        assert self_move.busy() and self_move.frozen() is None
        async with get_sessionmaker()() as db:
            with pytest.raises(jobs.JobRefused):
                await jobs.queue_job(db, instance=await db.get(Instance, inst.id), user=None)
    finally:
        gate.set()
        await self_move._task
    assert self_move.busy() is None


async def test_frozen_requests(admin_client, hosts):
    self_move._frozen_reason = "Slipway is moving to another host"
    assert self_move.frozen_refusal("POST", "/api/v1/instances") == "Slipway is moving to another host"
    assert self_move.frozen_refusal("GET", "/api/v1/instances") is None
    assert self_move.frozen_refusal("POST", "/api/v1/auth/login") is None
    assert self_move.frozen_refusal("POST", "/api/v1/updates/move/release") is None
    page = await admin_client.get("/updates")
    assert page.status_code == 200 and "Slipway is moving to another host" in page.text


# ---------------------------------------------------------------------------- restart


async def _store(value: dict) -> None:
    async with get_sessionmaker()() as db:
        db.add(AppSetting(key="self_move", value=value))
        await db.commit()


@pytest.mark.parametrize("step, held", [("database", False), ("start", True)])
async def test_a_restart_mid_move_is_interrupted(hosts, step, held):
    await _store({"id": "20261206-100000-abcdef", "status": "running", "step": step, "done": [],
                  "target_host_name": "ubuntu", "dir": "/home/deploy/slipway-server"})
    await self_move.recover()
    state = await _move_state()
    assert state["status"] == "interrupted" and state["hold"] is held
    assert (self_move.frozen() is not None) is held


async def test_a_moved_copy_stays_frozen_until_released(admin_client, hosts):
    await _store({"id": "20261206-100000-abcdef", "status": "moved", "step": "finish", "done": [],
                  "target_host_name": "ubuntu", "address": "http://10.0.0.9:8000"})
    await self_move.recover()
    assert "http://10.0.0.9:8000" in self_move.frozen()
    resp = await admin_client.post("/api/v1/updates/move/release")
    assert resp.status_code == 200, resp.text
    assert self_move.frozen() is None and (await _move_state())["status"] == "released"
    assert await _events("updates.move_released")
    resp = await admin_client.post("/api/v1/updates/move/release")
    assert resp.status_code == 409


async def test_an_arrived_copy_is_not_frozen(hosts):
    await _store({"id": "20261206-100000-abcdef", "status": "arrived", "step": "finish", "done": []})
    await self_move.recover()
    assert self_move.frozen() is None


# ---------------------------------------------------------------------------- commands


def test_settings_sql_dollar_quotes_values():
    sql = self_move.settings_sql({"updates": {"dir": "/a'b", "note": "$x$ ; DROP TABLE users"}})
    tag = sql.split("VALUES (")[1].split(", ")[2].split("{")[0]
    assert tag.startswith("$sm") and tag.endswith("$")
    assert sql.count(tag) == 2 and "'/a'b'" not in sql
    assert sql.startswith("BEGIN;") and sql.rstrip().endswith("COMMIT;")


def test_commands_quote_paths():
    odd = "/home/deploy/my slipway"
    assert "'/home/deploy/my slipway'" in self_move.undo_command(odd, "move", keep_folder=False, override=False)
    assert "cd / && rmdir" not in self_move.undo_command(odd, "move", keep_folder=True, override=True)
    assert "sleep 20; docker compose stop" in self_move.stop_later_command(odd)
    read, write = self_move.files_copy_commands("/data/files", odd + "/data/files")
    assert ":/s:ro" in read and "'/home/deploy/my slipway/data/files:/d'" in write


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("existing", [True, False])
async def test_claim_and_cleanup_preserve_unrelated_files(tmp_path, hosts, existing):
    _, ubuntu = await _setup()
    folder = tmp_path / "a user's folder"
    origin = tmp_path / "origin"
    origin.mkdir()
    env = {"HOME": str(tmp_path), "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull}

    def shell(command):
        return subprocess.run(["/bin/sh", "-c", command], env=env, cwd=origin, capture_output=True, timeout=10)

    assert shell("git init -q && echo repo > tracked && git add tracked && "
                 "git -c user.name=Test -c user.email=test@example.org commit -qm test").returncode == 0
    if existing:
        hosts.target.answer("command -v git", 0, "git=1\ndocker=1\ncompose=1\ndir=empty\nwritable=1\ngithub=1")
    async with get_sessionmaker()() as db:
        plan = await self_move.plan(db, host_id=ubuntu.id, target_dir=str(folder))
    plan.origin = str(origin)
    clone = self_move.clone_command(plan, "mine")
    folder.mkdir()
    foreign = folder / "other"
    foreign.write_text("preserve")
    assert shell(clone).returncode != 0 and foreign.read_text() == "preserve"
    foreign.unlink()
    if not existing:
        assert shell(clone).returncode != 0  # even an empty folder that appeared after preflight
        folder.rmdir()
    assert shell(clone).returncode == 0
    foreign.write_text("preserve")
    assert shell(self_move.undo_command(str(folder), "different", keep_folder=True, override=False)).returncode != 0
    assert (folder / "tracked").read_text().strip() == "repo"
    assert shell(self_move.undo_command(str(folder), "mine", keep_folder=True, override=False)).returncode == 0
    assert list(folder.iterdir()) == [foreign] and foreign.read_text() == "preserve"


@pytest.mark.parametrize("down, ps, output, ok", [(1, 0, "", False), (0, 1, "", False),
                                               (0, 0, "container-id", False), (0, 0, "", True)])
def test_shutdown_command_checks_owner_and_both_exit_codes(tmp_path, down, ps, output, ok):
    marker = tmp_path / ".git" / "slipway-move"
    marker.parent.mkdir()
    marker.write_text("mine\n")
    fake = (f'docker() {{ echo "$1" >> calls; if [ "$1" = compose ]; then return {down}; fi; '
            f"echo '{output}'; return {ps}; }}; ")

    def stop(move):
        cmd = fake + self_move.stop_target_command(str(tmp_path), move)
        return subprocess.run(["/bin/sh", "-c", cmd], cwd=tmp_path, capture_output=True).returncode

    assert stop("different") != 0 and not (tmp_path / "calls").exists()
    assert (stop("mine") == 0) is ok
    assert (tmp_path / "calls").read_text().splitlines() == (["compose"] if down else ["compose", "ps"])


# ------------------------------------------------------------------------------- page


async def test_the_move_page_checks_and_offers_the_move(admin_client, hosts):
    _, ubuntu = await _setup()
    page = await admin_client.get("/updates/move")
    assert page.status_code == 200 and "ubuntu" in page.text and "Move Slipway" in page.text
    page = await admin_client.get(f"/updates/move?host={ubuntu.id}")
    assert page.status_code == 200
    assert "Ready to move" in page.text and "http://10.0.0.9:8000" in page.text
    assert "data-api=\"POST /api/v1/updates/move\"" in page.text
    hosts.target.answer("command -v git", 0, "git=1\ndocker=1\ncompose=1\ndir=taken\nwritable=1\ngithub=1")
    page = await admin_client.get(f"/updates/move?host={ubuntu.id}")
    assert "choose a new or empty folder" in page.text and "Ready to move" not in page.text


async def test_another_port_is_checked_and_written(admin_client, hosts):
    _, ubuntu = await _setup()
    resp = await admin_client.post("/api/v1/updates/move/check", json={"host_id": str(ubuntu.id), "port": 9000})
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert plan["port"] == 9000 and plan["address"] == "http://10.0.0.9:9000"
    assert any("port 9000" in w and "instead of 8000" in w for w in plan["warnings"])
    assert any(":9000->" in c for c in hosts.target.commands)
    assert (await admin_client.post("/api/v1/updates/move/check", json={"host_id": str(ubuntu.id), "port": 0})).status_code == 422
    resp = await admin_client.post("/api/v1/updates/move", json={"host_id": str(ubuntu.id), "port": 9000})
    assert resp.status_code == 202, resp.text
    await _wait_for_move()
    assert (await _move_state())["status"] == "moved"
    fix = next(c for c in hosts.target.commands if "sed -i" in c)
    assert "/^SLIPWAY_PORT=/d" in fix and "printf 'SLIPWAY_PORT=%s\\n' 9000 >> .env" in fix

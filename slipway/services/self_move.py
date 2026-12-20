"""Move Slipway itself to another host it manages (docs/updates.md, "Moving Slipway to another host").

Slipway can't stop its own container, but it can stop changing anything. While it moves it is *frozen*: its
background loops stop, the web UI and the API refuse every change (``frozen_refusal``), and no deployment or
upgrade can start. The database and the stored snapshots then hold still while they are copied.

The steps, in order (``STEPS``):

1. **check**: Slipway's own server is the host the Updates page names (its container and install folder are
   found there), the new host answers with its pinned key, has git and Docker Compose v2, the folder is new or
   empty, the port is free, nothing else uses the ``slipway`` compose project, the disk has room, and the new
   host can read the repository. No deployment or upgrade runs, and the image records its commit.
2. **prepare**, while Slipway keeps working: clone the repository into the folder and check out the commit that
   runs here, copy ``.env`` (and ``docker-compose.override.yml``), build the image and start an empty database.
3. **freeze**.
4. **database**: ``pg_dump`` here, ``pg_restore`` there, through Slipway (``RemoteSession.pipe_to``: neither
   host needs access to the other).
5. **files**: the stored snapshots folder, by throwaway containers, so owners and modes are kept.
6. **start**: write the new copy's own settings into its database (the Updates page points at the new host and
   folder; the move is recorded as ``arrived``, so the new copy isn't frozen), start it and wait until its
   health check passes three times in a row.
7. **finish**: this copy records ``moved`` and stops its containers on the old host ``STOP_DELAY`` seconds
   later, so the page can still say where Slipway went. A copy that is ``moved`` stays frozen if it is ever
   started again.

Rollback only touches a checkout claimed by this move. Once a start is attempted, the source stays frozen
until the target has been stopped and verified or an admin chooses to use this copy again (``release``).

Every value placed in a remote command is a validated path, sha, branch or port, quoted with ``shlex.quote``.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import logging
import posixpath
import re
import secrets
import shlex
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from slipway.db.session import session_scope
from slipway.models import AppSetting, Host, User
from slipway.services import audit, ssh, updates
from slipway.services.deployer import CLEANUP_IMAGE
from slipway.services.updates import UpdateError

log = logging.getLogger(__name__)
q = shlex.quote

SETTING_KEY = "self_move"
STEPS: tuple[tuple[str, str], ...] = (
    ("check", "Check both hosts"),
    ("prepare", "Prepare the new host"),
    ("freeze", "Pause Slipway"),
    ("database", "Copy the database"),
    ("files", "Copy stored snapshots"),
    ("start", "Start Slipway on the new host"),
    ("finish", "Stop this copy"),
)
STEP_NAMES = tuple(name for name, _ in STEPS)
# running: this copy is moving. failed: it stopped before the new copy took over; this one carries on.
# moved: the new copy took over and this one stopped (frozen if started again). arrived: the new copy's record.
# interrupted: a restart cut the move off. released: an admin chose to use this copy again after all.
STATUSES = ("running", "failed", "moved", "arrived", "interrupted", "released")

DEFAULT_DIR_NAME = "slipway-server"
LOG_LINES = 400
FLUSH_EVERY = 2.0
QUICK_TIMEOUT = 30
PREPARE_TIMEOUT = 3600  # cloning and building the image
DB_UP_TIMEOUT = 300
HEALTH_WAIT = 300
HEALTH_POLL = 5.0
HEALTHY_IN_A_ROW = 3
MAX_RESTARTS = 3
SETTLE = 2.0  # seconds after freezing, for requests that were already past the check to finish
STOP_DELAY = 20
SPACE_MARGIN_KB = 3 * 1024 * 1024  # Docker's images and the build
PROGRESS_EVERY = 10.0

MSG_FROZEN = "Slipway is moving to another host, so it can't change anything right now"
MSG_RUNNING = "Slipway is already moving"
MSG_NOT_CONFIGURED = "Set up the Updates page first: Slipway moves from the server it names there"

_PORT_RE = re.compile(r"^[0-9]{1,5}$")


def connect(target: ssh.SSHTarget) -> AbstractAsyncContextManager[ssh.RemoteSession]:
    """Open an SSH session (tests replace this)."""
    return ssh.open_session(target)


# ---------------------------------------------------------------------------- the freeze

_frozen_reason: str | None = None


def frozen() -> str | None:
    """Why Slipway refuses changes right now, or None."""
    return _frozen_reason


def busy() -> str | None:
    """Why deployments and upgrades can't start: frozen, or a move is preparing the new host."""
    if _frozen_reason is not None:
        return _frozen_reason
    if _task is not None and not _task.done():
        return "Slipway is moving to another host. Try again when the move ends."
    return None


# Writes that stay possible while frozen: signing in and out, and using a moved copy again.
_ALLOWED_WHILE_FROZEN = frozenset({
    "/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/updates/move/release",
})
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def frozen_refusal(method: str, path: str) -> str | None:
    """The refusal for a request while frozen, or None when it may go ahead."""
    reason = _frozen_reason
    if reason is None or method.upper() in _SAFE_METHODS or path in _ALLOWED_WHILE_FROZEN:
        return None
    return reason


# The background loops (host checks, update checks, renewals, ...): stopped while frozen, started again after.
_loop_factories: dict[str, Callable[[], Coroutine[Any, Any, None]]] = {}
_loop_tasks: dict[str, asyncio.Task[None]] = {}


def start_loops(factories: dict[str, Callable[[], Coroutine[Any, Any, None]]] | None = None) -> None:
    """Register (when given) and start the background loops, unless Slipway is frozen."""
    if factories is not None:
        _loop_factories.clear()
        _loop_factories.update(factories)
    if _frozen_reason is not None:
        return
    for name, factory in _loop_factories.items():
        task = _loop_tasks.get(name)
        if task is None or task.done():
            _loop_tasks[name] = asyncio.create_task(factory(), name=name)


async def stop_loops() -> None:
    tasks = list(_loop_tasks.values())
    _loop_tasks.clear()
    for task in tasks:
        task.cancel()
    for task in tasks:
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task


async def _freeze(reason: str) -> None:
    global _frozen_reason
    _frozen_reason = reason
    await stop_loops()


def _unfreeze() -> None:
    global _frozen_reason
    _frozen_reason = None
    start_loops()


# --------------------------------------------------------------------------- the setting

_state_lock = asyncio.Lock()
_start_lock = asyncio.Lock()
_task: asyncio.Task[None] | None = None


def _normalise(value: dict[str, Any] | None) -> dict[str, Any]:
    value = dict(value or {})
    if value.get("status") not in STATUSES:
        return {}
    return value


async def load(db: AsyncSession) -> dict[str, Any]:
    row = await db.scalar(select(AppSetting).where(AppSetting.key == SETTING_KEY))
    return _normalise(copy.deepcopy(row.value) if row else None)


@asynccontextmanager
async def edit(db: AsyncSession) -> AsyncIterator[dict[str, Any]]:
    """Read-modify-write of the ``self_move`` row, committed on exit (like ``updates.edit_state``)."""
    await db.commit()
    async with _state_lock:
        try:
            row = await db.scalar(
                select(AppSetting).where(AppSetting.key == SETTING_KEY).with_for_update()
                .execution_options(populate_existing=True)
            )
            if row is None:
                row = AppSetting(key=SETTING_KEY, value={})
                db.add(row)
            state = _normalise(copy.deepcopy(row.value))
            yield state
            row.value = copy.deepcopy(state)
            await db.commit()
        except BaseException:
            await db.rollback()
            raise


def _now() -> str:
    return updates._now()


def _moved_message(state: dict[str, Any]) -> str:
    where = state.get("address") or state.get("target_host_name") or "another host"
    return f"Slipway moved to {where}. This copy doesn't change anything any more"


def _held_message(state: dict[str, Any]) -> str:
    return (f"Slipway may be running on {state.get('target_host_name') or 'another host'}. "
            "This copy stays paused. Stop the other copy before choosing Use this copy again on the Updates page")


async def recover() -> None:
    """At startup: an unfinished move becomes ``interrupted``; a moved copy (or a held one) stays frozen."""
    global _frozen_reason
    async with session_scope() as db, edit(db) as state:
        if state.get("status") == "running":
            reached = state.get("step")
            started_new = reached in STEP_NAMES and STEP_NAMES.index(reached) >= STEP_NAMES.index("start")
            state["status"] = "interrupted"
            state["finished_at"] = _now()
            state["hold"] = started_new
            target = state.get("target_host_name") or "the new host"
            state["message"] = (
                _held_message(state) if started_new else
                f"The move stopped when Slipway restarted. This copy carries on. Before trying again, check "
                f"{state.get('dir') or 'the new folder'} on {target} and remove only what this move created."
            )
        status = state.get("status")
        if status == "moved":
            _frozen_reason = _moved_message(state)
        elif status == "interrupted" and state.get("hold"):
            _frozen_reason = _held_message(state)
        else:
            _frozen_reason = None


async def overview(db: AsyncSession) -> dict[str, Any]:
    state = await load(db)
    done = set(state.get("done") or [])
    current = state.get("step")
    steps = []
    for name, label in STEPS:
        if name in done:
            mark = "done"
        elif name == current:
            mark = "running" if state.get("status") == "running" else "failed"
        else:
            mark = "pending"
        steps.append({"name": name, "label": label, "state": mark})
    return {"move": state or None, "steps": steps, "frozen": _frozen_reason,
            "running": state.get("status") == "running",
            "can_release": state.get("status") == "moved" or (state.get("status") == "interrupted" and bool(state.get("hold")))}


# ------------------------------------------------------------------------------ the plan


@dataclass
class Plan:
    source: Host
    source_dir: str
    target: Host
    target_dir: str
    port: int
    origin: str = field(repr=False)  # may hold a token: never stored or shown as it is
    data_dir: str  # on the old host
    override: bool
    commit: str
    branch: str
    db_bytes: int
    files_kb: int
    free_kb: int
    dir_existed: bool
    warnings: list[str]

    @property
    def files_dir(self) -> str:
        return posixpath.join(self.data_dir, "files")

    @property
    def target_files_dir(self) -> str:
        return posixpath.join(self.target_dir, "data", "files")

    @property
    def address(self) -> str:
        return f"http://{self.target.hostname}:{self.port}"

    def summary(self) -> dict[str, Any]:
        return {
            "source_host_id": str(self.source.id), "source_host_name": self.source.name, "source_dir": self.source_dir,
            "target_host_id": str(self.target.id), "target_host_name": self.target.name, "dir": self.target_dir,
            "port": self.port, "address": self.address, "origin": updates.redact(self.origin),
            "commit": self.commit, "branch": self.branch, "override": self.override,
            "db_bytes": self.db_bytes, "files_kb": self.files_kb, "free_kb": self.free_kb, "warnings": self.warnings,
        }


def _sections(output: str, sep: str, count: int) -> list[str]:
    return updates._sections(output, sep, count)


def _flags(output: str) -> dict[str, str]:
    """``key=value`` lines a check command printed."""
    flags: dict[str, str] = {}
    for line in output.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and re.fullmatch(r"[a-z_]{1,20}", key):
            flags[key] = value.strip()
    return flags


def _int(value: str | None) -> int:
    value = (value or "").strip().split()[0] if (value or "").strip() else ""
    return int(value) if value.isdigit() else 0


def _env_value(raw: str) -> str:
    """A value from a ``.env`` line, without surrounding quotes."""
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value


def _inside(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


def source_info_command(folder: str, sep: str) -> str:
    sql = "select pg_database_size(current_database())"
    return "; ".join([
        f"cd -- {q(folder)} || exit 3",
        f"echo {q(sep)}", "git remote get-url origin 2>/dev/null",
        f"echo {q(sep)}", "sed -n 's/^SLIPWAY_DATA_DIR=//p' .env 2>/dev/null | tail -n 1",
        f"echo {q(sep)}", "sed -n 's/^SLIPWAY_PORT=//p' .env 2>/dev/null | tail -n 1",
        f"echo {q(sep)}", "test -f docker-compose.override.yml && echo yes",
        f"echo {q(sep)}", "test -f .env && echo yes",
        f"echo {q(sep)}", f"docker compose exec -T db psql -U slipway -d slipway -Atc {q(sql)} </dev/null 2>/dev/null",
    ])


def files_size_command(files_dir: str) -> str:
    return (f"docker run --rm --network none -v {q(files_dir + ':/f:ro')} {CLEANUP_IMAGE} du -sk /f 2>/dev/null "
            "| tail -n 1")


def target_check_command(folder: str, port: int, origin: str) -> str:
    t = q(folder)
    return "; ".join([
        "command -v git >/dev/null 2>&1 && echo git=1",
        "docker info >/dev/null 2>&1 && echo docker=1",
        "docker compose version >/dev/null 2>&1 && echo compose=1",
        f"if [ -L {t} ]; then echo dir=taken; elif [ -e {t} ]; then "
        f"if [ -d {t} ] && entries=$(ls -A {t} 2>/dev/null) && [ -z \"$entries\" ]; then echo dir=empty; "
        "else echo dir=taken; fi; else echo dir=absent; fi",
        f"d={t}; while [ ! -e \"$d\" ]; do d=$(dirname -- \"$d\"); done",
        "[ -d \"$d\" ] && [ -w \"$d\" ] && echo writable=1",
        "echo free=$(df -Pk \"$d\" 2>/dev/null | awk 'NR==2 {print $4}')",
        "[ -n \"$(docker ps -aq --filter label=com.docker.compose.project=slipway 2>/dev/null)\" ] && echo project=1",
        f"docker ps --format '{{{{.Ports}}}}' 2>/dev/null | tr ',' '\\n' | grep -Eq ':{port}->' && echo port=1",
        f"(ss -Hltn 2>/dev/null || netstat -ltn 2>/dev/null) | awk '{{print $4}}' | grep -Eq '[:.]{port}$' && echo port=1",
        f"GIT_TERMINAL_PROMPT=0 timeout 60 git ls-remote {q(origin)} HEAD </dev/null >/dev/null 2>&1 && echo github=1",
        "true",
    ])


def _refuse_deploy_root(target: Host, target_dir: str) -> None:
    deploy_root = posixpath.normpath(target.deploy_root or "/")
    if _inside(target_dir, deploy_root) or _inside(deploy_root, target_dir):
        raise UpdateError(409, f"{target_dir} overlaps {deploy_root}, where Slipway deploys instances on "
                               f"{target.name}: choose another folder", "dir")


async def plan(db: AsyncSession, *, host_id: uuid.UUID, target_dir: str | None, port: int | None = None) -> Plan:
    """Check both hosts and say what a move would do. Changes nothing anywhere. ``port`` replaces SLIPWAY_PORT."""
    if not updates.in_docker():
        raise UpdateError(409, updates.MSG_NOT_IN_DOCKER)
    state = await updates.load_state(db)
    if not updates.configured(state):
        raise UpdateError(409, MSG_NOT_CONFIGURED, "host_id")
    if (await load(db)).get("status") == "running":
        raise UpdateError(409, MSG_RUNNING)
    if await updates.upgrade_running(db):
        raise UpdateError(409, updates.MSG_UPGRADING)
    if await updates.deployment_active(db):
        raise UpdateError(409, updates.MSG_DEPLOYMENT_RUNNING)
    if target_dir is not None and not updates.valid_dir(target_dir):
        raise UpdateError(422, "Give a full folder path, starting with /", "dir")
    source = await updates.verified_host(db, state)
    target = await db.get(Host, host_id)
    if target is None:
        raise UpdateError(404, "Host not found", "host_id")
    if target.id == source.id or (target.hostname, target.port) == (source.hostname, source.port):
        raise UpdateError(409, f"Slipway already runs on {target.name}", "host_id")
    if not target.is_pinned:
        raise UpdateError(409, f"Check {target.name} first so Slipway pins its SSH key", "host_id")
    if target_dir is not None:
        _refuse_deploy_root(target, target_dir)
    commit = updates._from_commit(None)
    branch = updates.running_version()["branch"] or state["branch"]
    source_dir = state["dir"]
    try:
        source_target = ssh.SSHTarget.from_host(source)
        target_target = ssh.SSHTarget.from_host(target)
    except ssh.SSHError as exc:
        raise UpdateError(409, str(exc), "host_id") from exc
    await db.commit()

    async with connect(source_target) as src, connect(target_target) as dst:
        found = await updates.self_check(src, source)
        if found != source_dir:
            raise UpdateError(409, f"Slipway runs from {found} on {source.name}, not {source_dir}: save the host "
                                   "on the Updates page again")
        sep = updates._sep()
        status, out = await src.run(source_info_command(source_dir, sep), check=False, timeout=QUICK_TIMEOUT)
        if status != 0:
            raise UpdateError(502, f"Couldn't read the install folder on {source.name}: {updates.redact(ssh.clip(out, 500))}")
        _, origin, data_raw, port_raw, override, env_file, db_size = _sections(out, sep, 7)
        origin = origin.strip().splitlines()[-1].strip() if origin.strip() else ""
        if not origin:
            raise UpdateError(409, f"The install folder on {source.name} has no origin remote to clone from")
        if env_file.strip() != "yes":
            raise UpdateError(409, f"The install folder on {source.name} has no .env")
        data_value = _env_value(data_raw.strip().splitlines()[-1]) if data_raw.strip() else ""
        data_dir = posixpath.normpath(posixpath.join(source_dir, data_value or "./data"))
        if not updates.valid_dir(data_dir):
            raise UpdateError(409, f"SLIPWAY_DATA_DIR on {source.name} isn't a usable folder")
        port_value = _env_value(port_raw.strip().splitlines()[-1]) if port_raw.strip() else ""
        old_port = int(port_value) if _PORT_RE.fullmatch(port_value) and 0 < int(port_value) < 65536 else 8000
        port = port or old_port
        db_bytes = _int(db_size.strip().splitlines()[-1] if db_size.strip() else "")
        if db_bytes <= 0:
            raise UpdateError(502, f"Couldn't read the size of Slipway's database on {source.name}")
        files_dir = posixpath.join(data_dir, "files")
        _, files_out = await src.run(files_size_command(files_dir), check=False, timeout=120)
        files_kb = _int(files_out)

        if target_dir is None:
            _, home = await dst.run('printf "%s" "$HOME"', check=False, timeout=QUICK_TIMEOUT)
            home = home.strip().splitlines()[-1].strip() if home.strip() else ""
            target_dir = posixpath.join(home, DEFAULT_DIR_NAME) if updates.valid_dir(home) else ""
            if not updates.valid_dir(target_dir):
                raise UpdateError(422, f"Couldn't find {target.username}'s home folder on {target.name}: give a folder", "dir")
        _refuse_deploy_root(target, target_dir)
        _, out = await dst.run(target_check_command(target_dir, port, origin), check=False, timeout=120)
        flags = _flags(out)

    who = f"{target.username} on {target.name}"
    if flags.get("docker") != "1":
        raise UpdateError(409, f"{who} can't run docker", "host_id")
    if flags.get("compose") != "1":
        raise UpdateError(409, f"{target.name} has no Docker Compose v2 (the docker compose command)", "host_id")
    if flags.get("git") != "1":
        raise UpdateError(409, f"{target.name} has no git", "host_id")
    if flags.get("dir") not in ("absent", "empty"):
        raise UpdateError(409, f"{target_dir} on {target.name} isn't empty: choose a new or empty folder", "dir")
    if flags.get("writable") != "1":
        raise UpdateError(409, f"{who} can't write {target_dir}: create it and give it to {target.username}, "
                               "or choose a folder they can write", "dir")
    if flags.get("project") == "1":
        raise UpdateError(409, f"{target.name} already has containers of a compose project named slipway", "host_id")
    if flags.get("port") == "1":
        raise UpdateError(409, f"Port {port} is in use on {target.name}. Slipway answers on it (SLIPWAY_PORT)", "host_id")
    if flags.get("github") != "1":
        raise UpdateError(409, f"{target.name} can't read the repository {updates.redact(origin)}", "host_id")
    free_kb = _int(flags.get("free"))
    need_kb = files_kb + 2 * (db_bytes // 1024) + SPACE_MARGIN_KB
    if free_kb and free_kb < need_kb:
        raise UpdateError(409, f"{target.name} has {free_kb // 1024} MB free where {target_dir} goes; the move needs "
                               f"about {need_kb // 1024} MB", "dir")

    warnings: list[str] = []
    if port != old_port:
        warnings.append(f"Slipway answers on port {port} on the new host instead of {old_port} (SLIPWAY_PORT).")
    if override.strip() == "yes":
        warnings.append("docker-compose.override.yml is copied too. Check that it suits the new host.")
    if data_value:
        warnings.append(f"SLIPWAY_DATA_DIR is {data_value} here. On the new host the data goes in "
                        f"{posixpath.join(target_dir, 'data')} instead.")
    return Plan(source=source, source_dir=source_dir, target=target, target_dir=target_dir, port=port, origin=origin,
                data_dir=data_dir, override=override.strip() == "yes", commit=commit, branch=branch,
                db_bytes=db_bytes, files_kb=files_kb, free_kb=free_kb, dir_existed=flags.get("dir") == "empty",
                warnings=warnings)


# ---------------------------------------------------------------------------- commands


def clone_command(plan: Plan, move_id: str) -> str:
    """Reserve a new folder exclusively. Git also checks for an empty destination at clone time."""
    t = q(plan.target_dir)
    claim = (f"[ -d {t} ] && [ ! -L {t} ]" if plan.dir_existed else
             f"(umask 077 && mkdir -p -- {q(posixpath.dirname(plan.target_dir))} && mkdir -- {t})")
    return (f"{claim} && GIT_TERMINAL_PROMPT=0 git clone --quiet -- {q(plan.origin)} {t} </dev/null 2>&1 "
            f"&& cd -- {t} && printf '%s\\n' {q(move_id)} > .git/slipway-move")


def _owned_checkout(folder: str, move_id: str) -> str:
    """Refuse a missing or replaced destination before touching containers or files."""
    return (f"[ ! -L {q(folder)} ] && cd -- {q(folder)} && [ ! -L .git ] "
            f'&& [ "$(cat .git/slipway-move)" = {q(move_id)} ]')


def env_fix_command(folder: str, port: int) -> str:
    """The copied ``.env``: the old host's data folder doesn't apply here, the port is the one checked, and only
    its owner may read it."""
    return (f"cd -- {q(folder)} && sed -i '/^SLIPWAY_DATA_DIR=/d; /^SLIPWAY_PORT=/d' .env "
            f"&& printf 'SLIPWAY_PORT=%s\\n' {int(port)} >> .env && chmod 600 .env")


def files_dir_command(folder: str) -> str:
    files = posixpath.join(folder, "data", "files")
    return (f"mkdir -p -- {q(files)} && docker run --rm --network none -v {q(files + ':/f')} {CLEANUP_IMAGE} "
            "sh -c 'chown 10001:10001 /f && chmod 700 /f'")


def build_command(plan: Plan, built_at: str) -> str:
    stamp = f"SLIPWAY_COMMIT={q(plan.commit)} SLIPWAY_BRANCH={q(plan.branch)} SLIPWAY_BUILT_AT={q(built_at)}"
    return f"cd -- {q(plan.target_dir)} && docker compose pull --quiet db 2>&1 && {stamp} docker compose build slipway 2>&1"


def db_up_command(folder: str) -> str:
    return f"cd -- {q(folder)} && docker compose up -d --wait db 2>&1"


def dump_command(folder: str) -> str:
    return f"cd -- {q(folder)} && docker compose exec -T db pg_dump -U slipway -d slipway -Fc"


def restore_command(folder: str) -> str:
    return (f"cd -- {q(folder)} && docker compose exec -T db pg_restore -U slipway -d slipway "
            "--exit-on-error --single-transaction --no-owner")


def files_copy_commands(source_files: str, target_files: str) -> tuple[str, str]:
    tar = "tar --numeric-owner"
    return (
        f"docker run --rm --network none -v {q(source_files + ':/s:ro')} {CLEANUP_IMAGE} {tar} -C /s -cf - .",
        f"docker run --rm -i --network none -v {q(target_files + ':/d')} {CLEANUP_IMAGE} {tar} -C /d -xpf -",
    )


def psql_command(folder: str) -> str:
    return f"cd -- {q(folder)} && docker compose exec -T db psql -U slipway -d slipway -v ON_ERROR_STOP=1 -q"


def settings_sql(values: dict[str, dict[str, Any]]) -> str:
    """Upserts of ``app_settings`` rows, each value in a dollar quote no JSON text can close."""
    tag = "$sm" + secrets.token_hex(8) + "$"
    lines = ["BEGIN;"]
    for key, value in values.items():
        text = json.dumps(value, separators=(",", ":"))
        assert tag not in text
        lines.append(
            f"INSERT INTO app_settings (id, key, value) VALUES ('{uuid.uuid4()}', '{key}', {tag}{text}{tag}) "
            "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();"
        )
    lines.append("COMMIT;")
    return "\n".join(lines) + "\n"


def start_command(folder: str) -> str:
    return f"cd -- {q(folder)} && docker compose up -d --no-build slipway 2>&1"


def health_command(folder: str) -> str:
    fmt = "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.RestartCount}} {{.State.Status}}"
    return f"cd -- {q(folder)} && docker inspect --format {q(fmt)} $(docker compose ps -aq slipway) 2>&1"


def logs_command(folder: str) -> str:
    return f"cd -- {q(folder)} && docker compose logs --no-color --tail 60 slipway 2>&1"


def stop_target_command(folder: str, move_id: str) -> str:
    """Only a successful shutdown and a successful, empty listing confirm that the target stopped."""
    return (f"{_owned_checkout(folder, move_id)} && docker compose down --remove-orphans 2>&1 "
            "&& remaining=$(docker ps -aq --filter label=com.docker.compose.project=slipway) "
            '&& [ -z "$remaining" ]')


def undo_command(folder: str, move_id: str, *, keep_folder: bool, override: bool) -> str:
    """Remove the move's files, leaving unrelated files alone. Only the two data folders need root."""
    # Check the marker again inside the container, against the directory Docker actually mounted.
    cleanup = ('cd /r && [ ! -L .git ] && [ "$(cat .git/slipway-move)" = "$1" ] && [ ! -L data ] '
               '&& rm -rf -- data/postgres data/files')
    parts = [
        _owned_checkout(folder, move_id),
        f"if [ -d data ]; then docker run --rm --network none -v {q(folder + ':/r')} {CLEANUP_IMAGE} "
        f"sh -c {q(cleanup)} sh {q(move_id)} && rmdir -- data; fi",
        "git rm -qr -- .",
        "rm -f -- .env" + (" docker-compose.override.yml" if override else ""),
        "rm -rf -- .git",
    ]
    if not keep_folder:
        parts.append(f"cd / && rmdir -- {q(folder)}")
    return " && ".join(parts)


def stop_later_command(folder: str, delay: int = STOP_DELAY) -> str:
    """Stop the old copy's containers ``delay`` seconds from now, in a job that outlives the SSH session."""
    job = f"sh -c {q(f'sleep {int(delay)}; docker compose stop')} </dev/null >/dev/null 2>&1 &"
    return (f"cd -- {q(folder)} && if command -v setsid >/dev/null 2>&1; then setsid nohup {job} "
            f"else nohup {job} fi; echo scheduled")


# ------------------------------------------------------------------------------ the run


class _Recorder:
    """Keeps the move's log and steps, and writes them to the ``self_move`` row now and then."""

    def __init__(self, move_id: str) -> None:
        self.move_id = move_id
        self.lines: deque[str] = deque(maxlen=LOG_LINES)
        self.done: list[str] = []
        self.last_flush = 0.0

    async def line(self, text: str) -> None:
        self.lines.append(ssh.clip_line(updates.redact(text)))
        if time.monotonic() - self.last_flush >= FLUSH_EVERY:
            await self.flush()

    async def step(self, name: str) -> None:
        await self.line(f"== {dict(STEPS)[name]}")
        await self.flush(step=name)

    async def finish_step(self, name: str) -> None:
        if name not in self.done:
            self.done.append(name)
        await self.flush()

    async def flush(self, **changes: Any) -> None:
        self.last_flush = time.monotonic()
        async with session_scope() as db, edit(db) as state:
            if state.get("id") != self.move_id:
                return
            state["log"] = list(self.lines)
            state["done"] = list(self.done)
            state.update(changes)


class _Progress:
    def __init__(self, rec: _Recorder, what: str, size_kb: int) -> None:
        self.rec, self.what, self.size_kb, self.last = rec, what, size_kb, time.monotonic()

    async def __call__(self, copied: int) -> None:
        if time.monotonic() - self.last < PROGRESS_EVERY:
            return
        self.last = time.monotonic()
        of = f" of about {self.size_kb // 1024} MB" if self.size_kb else ""
        await self.rec.line(f"  {self.what}: {copied // (1024 * 1024)} MB{of} copied")


class _Failed(Exception):
    pass


async def start(
    db: AsyncSession, *, host_id: uuid.UUID, target_dir: str | None, ctx_via: str, actor: User, port: int | None = None,
    request: Request | None = None,
) -> str:
    """Check, record and start a move in the background; returns its id."""
    global _task
    if ctx_via != "session":
        raise UpdateError(403, "A move can only be started from the web UI")
    if _start_lock.locked():
        raise UpdateError(409, MSG_RUNNING)
    async with _start_lock:
        the_plan = await plan(db, host_id=host_id, target_dir=target_dir, port=port)
        move_id = updates.new_run_id()
        async with edit(db) as state:
            if state.get("status") == "running":
                raise UpdateError(409, MSG_RUNNING)
            state.clear()
            state.update({
                "id": move_id, "status": "running", "step": "check", "done": ["check"], "log": [],
                "started_at": _now(), "finished_at": None, "by": str(actor.id), "by_name": actor.display_name,
                "message": None, "hold": False, **the_plan.summary(),
            })
            audit.record(
                db, "updates.move_started", actor=actor, request=request,
                summary=f"Started moving Slipway from {the_plan.source.name} to {the_plan.target.name}:{the_plan.target_dir}",
                details={"id": move_id, **{k: v for k, v in the_plan.summary().items() if k != "warnings"}},
            )
        _task = asyncio.create_task(_run(move_id, the_plan), name=f"self-move-{move_id}")
        return move_id


async def _run(move_id: str, the_plan: Plan) -> None:
    rec = _Recorder(move_id)
    rec.done = ["check"]
    made_target = False
    compose_started = False
    may_be_running = False
    launching = False
    try:
        async with connect(ssh.SSHTarget.from_host(the_plan.source)) as src, \
                connect(ssh.SSHTarget.from_host(the_plan.target)) as dst:
            try:
                t = the_plan.target_dir
                await rec.step("prepare")
                await rec.line(f"Cloning {updates.redact(the_plan.origin)} into {t} on {the_plan.target.name}")
                await dst.run(clone_command(the_plan, move_id), on_line=rec.line, timeout=PREPARE_TIMEOUT)
                made_target = True
                await dst.run(f"{_owned_checkout(t, move_id)} && git -c advice.detachedHead=false checkout "
                              f"-q -B {q(the_plan.branch)} {q(the_plan.commit)} 2>&1",
                              on_line=rec.line, timeout=PREPARE_TIMEOUT)
                await rec.line("Copying .env")
                await src.pipe_to(dst, f"cat -- {q(the_plan.source_dir + '/.env')}",
                                  f"umask 077 && cat > {q(t + '/.env')}")
                await dst.run(env_fix_command(t, the_plan.port), on_line=rec.line, timeout=QUICK_TIMEOUT)
                if the_plan.override:
                    await rec.line("Copying docker-compose.override.yml")
                    await src.pipe_to(dst, f"cat -- {q(the_plan.source_dir + '/docker-compose.override.yml')}",
                                      f"cat > {q(t + '/docker-compose.override.yml')}")
                await dst.run(files_dir_command(t), on_line=rec.line, timeout=DB_UP_TIMEOUT)
                await rec.line(f"Building Slipway {the_plan.commit[:7]} on {the_plan.target.name}")
                await dst.run(build_command(the_plan, _now()), on_line=rec.line, timeout=PREPARE_TIMEOUT)
                await rec.line("Starting the new, empty database")
                compose_started = True  # even a failed compose up can leave containers
                await dst.run(db_up_command(t), on_line=rec.line, timeout=DB_UP_TIMEOUT)
                await rec.finish_step("prepare")

                await rec.step("freeze")
                await _freeze(f"{MSG_FROZEN} ({the_plan.source.name} to {the_plan.target.name})")
                await asyncio.sleep(SETTLE)
                async with session_scope() as db:
                    if await updates.deployment_active(db):
                        raise _Failed("A deployment started before Slipway paused. Try again when it finishes.")
                await rec.line("Slipway is paused: changes are refused until the move ends")
                await rec.finish_step("freeze")

                await rec.step("database")
                copied = await src.pipe_to(dst, dump_command(the_plan.source_dir), restore_command(t),
                                           on_progress=_Progress(rec, "database", the_plan.db_bytes // 1024))
                await rec.line(f"Database copied ({copied // 1024} KB dump)")
                await rec.finish_step("database")

                await rec.step("files")
                read, write = files_copy_commands(the_plan.files_dir, the_plan.target_files_dir)
                copied = await src.pipe_to(dst, read, write, on_progress=_Progress(rec, "snapshots", the_plan.files_kb))
                await rec.line(f"Stored snapshots copied ({copied // (1024 * 1024)} MB)")
                await rec.finish_step("files")

                await rec.step("start")  # durable before launch: recover() holds this copy after a restart
                values = await _new_copy_settings(move_id, the_plan, rec)
                await dst.run(psql_command(t), input=settings_sql(values), on_line=rec.line, timeout=QUICK_TIMEOUT)
                may_be_running = launching = True
                await dst.run(start_command(t), on_line=rec.line, timeout=DB_UP_TIMEOUT)
                launching = False
                await _wait_healthy(dst, t, rec)
            except Exception as exc:
                # A lost connection during "up" can leave that command in flight. Never race it with "down".
                if launching and not (isinstance(exc, ssh.CommandFailed) and exc.exit_status > 0):
                    raise
                if made_target and await _undo(rec, dst, the_plan, compose_started):
                    may_be_running = False
                raise
            await rec.finish_step("start")
            await _finish(rec, src, the_plan)
    except asyncio.CancelledError:
        raise  # Slipway is stopping: recover() marks it interrupted at the next start
    except BaseException as exc:
        known = isinstance(exc, (_Failed, UpdateError, ssh.SSHError))
        if not known:
            log.exception("Moving Slipway failed")
        message = updates.redact(ssh.clip(str(exc) if known else f"{type(exc).__name__}: {exc}", 2000))
        await rec.line(f"Failed: {message}")
        if may_be_running:
            await _hold(rec, the_plan, message)
            return
        _unfreeze()
        await rec.flush(status="failed", finished_at=_now(),
                        message=f"{message}. Nothing changed here: Slipway carries on on {the_plan.source.name}.")
        async with session_scope() as db:
            audit.record(db, "updates.move_failed", summary=f"Moving Slipway to {the_plan.target.name} failed: {message}",
                         details={"id": move_id})
            await db.commit()


async def _hold(rec: _Recorder, the_plan: Plan, message: str) -> None:
    global _frozen_reason
    state = {"target_host_name": the_plan.target.name}
    _frozen_reason = _held_message(state)
    await rec.flush(status="interrupted", hold=True, finished_at=_now(), address=the_plan.address,
                    message=f"{message}. {_held_message(state)}.")


async def _new_copy_settings(move_id: str, the_plan: Plan, rec: _Recorder) -> dict[str, dict[str, Any]]:
    """The rows the new copy starts with: Updates pointing at the new host and folder, and the move as arrived."""
    async with session_scope() as db:
        state = await updates.load_state(db)
        moved = await load(db)
    target = the_plan.target
    state.update({"host_id": str(target.id), "host_name": target.name, "hostname": target.hostname, "port": target.port,
                  "username": target.username, "host_fingerprint": target.host_key_fingerprint,
                  "dir": the_plan.target_dir, "branch": the_plan.branch, "last_check": None, "branches": []})
    arrived = {**moved, "status": "arrived", "finished_at": _now(), "hold": False,
               "message": f"Slipway moved here from {the_plan.source.name}.",
               "done": [*rec.done, "start", "finish"], "step": "finish"}
    arrived["log"] = [*arrived.get("log", []), "== Arrived: this copy took over"][-LOG_LINES:]
    return {updates.SETTING_KEY: state, SETTING_KEY: arrived}


async def _wait_healthy(dst: ssh.RemoteSession, folder: str, rec: _Recorder) -> None:
    await rec.line("Waiting for the new copy to pass its health check")
    deadline = time.monotonic() + HEALTH_WAIT
    in_a_row = 0
    while time.monotonic() < deadline:
        await asyncio.sleep(HEALTH_POLL)
        _, out = await dst.run(health_command(folder), check=False, timeout=QUICK_TIMEOUT)
        parts = (out.strip().splitlines() or [""])[-1].split()
        health, restarts = (parts[0], _int(parts[1])) if len(parts) >= 2 else ("unknown", 0)
        if restarts >= MAX_RESTARTS:
            break
        in_a_row = in_a_row + 1 if health == "healthy" else 0
        if in_a_row >= HEALTHY_IN_A_ROW:
            await rec.line("The new copy is healthy")
            return
    _, logs = await dst.run(logs_command(folder), check=False, timeout=QUICK_TIMEOUT)
    for line in logs.splitlines()[-60:]:
        await rec.line(f"  {line}")
    raise _Failed("Slipway didn't become healthy on the new host (its last lines are in the log)")


async def _undo(rec: _Recorder, dst: ssh.RemoteSession, the_plan: Plan, compose_started: bool) -> bool:
    """Return whether the new copy is confirmed stopped. Leave its files intact if shutdown is uncertain."""
    folder = the_plan.target_dir
    if compose_started:
        try:
            await rec.line(f"Stopping the new copy on {the_plan.target.name}")
            await dst.run(stop_target_command(folder, rec.move_id), on_line=rec.line, timeout=DB_UP_TIMEOUT)
        except ssh.SSHError as exc:
            await rec.line(f"Couldn't confirm the new copy stopped: {updates.redact(str(exc))}")
            return False
    try:
        await rec.line(f"Removing what the move made in {folder} on {the_plan.target.name}")
        await dst.run(undo_command(folder, rec.move_id, keep_folder=the_plan.dir_existed, override=the_plan.override),
                      on_line=rec.line, timeout=DB_UP_TIMEOUT)
    except ssh.SSHError as exc:
        await rec.line(f"Couldn't remove all the move's files: {updates.redact(str(exc))}")
    return True


async def _finish(rec: _Recorder, src: ssh.RemoteSession, the_plan: Plan) -> None:
    global _frozen_reason
    address = the_plan.address
    _frozen_reason = f"Slipway moved to {the_plan.target.name} ({address}). This copy doesn't change anything any more"
    await rec.step("finish")
    await rec.line(f"Slipway now runs on {the_plan.target.name}: {address}. Point your reverse proxy or DNS there.")
    try:
        await src.run(stop_later_command(the_plan.source_dir), timeout=QUICK_TIMEOUT)
        stop_note = f"This copy stops in {STOP_DELAY} seconds."
    except ssh.SSHError as exc:
        stop_note = (f"This copy couldn't stop itself ({updates.redact(str(exc))}): run docker compose stop in "
                     f"{the_plan.source_dir} on {the_plan.source.name}.")
    await rec.line(stop_note)
    await rec.finish_step("finish")
    message = f"Slipway moved to {the_plan.target.name} ({address}). {stop_note}"
    await rec.flush(status="moved", finished_at=_now(), message=message, address=address)
    async with session_scope() as db:
        audit.record(db, "updates.moved", summary=f"Moved Slipway to {the_plan.target.name}:{the_plan.target_dir}",
                     details={"id": rec.move_id, "address": address})
        await db.commit()


async def release(db: AsyncSession, *, ctx_via: str, actor: User, request: Request | None = None) -> dict[str, Any]:
    """Use this copy again after a move: unfreeze it and start its loops. The other copy must be stopped first."""
    if ctx_via != "session":
        raise UpdateError(403, "This can only be done from the web UI")
    async with edit(db) as state:
        status = state.get("status")
        if not (status == "moved" or (status == "interrupted" and state.get("hold"))):
            raise UpdateError(409, "This copy isn't held by a move")
        state["status"] = "released"
        state["hold"] = False
        state["message"] = f"Used again on {_now()} by {actor.display_name}"
        audit.record(db, "updates.move_released", actor=actor, request=request,
                     summary=f"Used this copy of Slipway again after the move to {state.get('target_host_name')}",
                     details={"id": state.get("id")})
    _unfreeze()
    return await overview(db)

"""Host logs in Tideline: Slipway installs and updates Tideline's log agent on the hosts that ask for it.

Tideline (a log collector) serves its host agent as two files, ``/agent/compose.yaml`` and ``/agent/vector.yaml``:
a Vector container that sends every container's output and the host's syslog. The integration is a Tideline URL
and an API token (``tdt_…``, role editor) under Settings → Integrations. A host with **Send logs to Tideline**
on (``Host.log_agent["enabled"]``) gets the agent in ``<deploy root>/tideline-agent``:

* Slipway registers the host as a Tideline source (``POST /api/sources/register``, the source named after the
  host), which answers with a fresh ingest key; Tideline retires the previous key of the same label ten minutes
  later, so the running agent hands over without losing lines;
* it writes the two files and a private ``.env`` (``TIDELINE_URL``, ``TIDELINE_KEY``, ``TIDELINE_HOST``) over
  SFTP, never on a command line, and runs ``docker compose up -d``. On Unraid, a deploy root that lives in RAM
  (outside ``/mnt`` and ``/boot``) is not used: the agent goes in ``/mnt/user/appdata/tideline-agent``.

``sync`` runs when the toggle is turned on, on **Reinstall**, and after each background host check. It
reinstalls only when the agent's files, the Tideline URL or the source name changed since the last install, or
the agent container isn't running; otherwise it only checks. Turning the toggle off stops the agent and removes
its folder; the source and its logs stay in Tideline.

Each instance's logs are one Tideline search away: the agent tags each line with the container's compose project
(``slipway-<slug>`` for compose and app instances) or, without one, the container name (``slipway-<slug>``
too), so ``search_url`` filters on the source and that name.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import posixpath
import re
import shlex
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlencode

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from slipway.db.base import utcnow
from slipway.db.session import session_scope
from slipway.models import AppSetting, BuildSource, Host, Instance
from slipway.services import ssh

log = logging.getLogger(__name__)

SETTING_KEY = "tideline"
# Tideline API tokens are "tdt_" and URL-safe base64; it lists each by its first characters.
TOKEN_RE = re.compile(r"^tdt_[A-Za-z0-9_-]{20,200}$")
TOKEN_PREFIX_LEN = 12
# Tideline's own rule for source names.
SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
AGENT_DIR = "tideline-agent"
AGENT_CONTAINER = "tideline-agent"
KEY_LABEL = "agent"
FILES = ("compose.yaml", "vector.yaml")
# A first install pulls the Vector image.
INSTALL_TIMEOUT = 600

# Host.log_agent["status"]
INSTALLING = "installing"
RUNNING = "running"
FAILED = "failed"
REMOVING = "removing"

open_session = ssh.open_session  # replaced in tests


class TidelineError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


# ------------------------------------------------------------------------ settings


@dataclass(frozen=True)
class TidelineConfig:
    url: str
    token: str


async def load_config(db: AsyncSession) -> TidelineConfig | None:
    """The configured integration, or None when it is not set up (or its token can't be decrypted)."""
    row = await db.scalar(select(AppSetting).where(AppSetting.key == SETTING_KEY))
    if row is None or not row.secret or not (row.value or {}).get("url"):
        return None
    return TidelineConfig(url=row.value["url"], token=row.secret)


async def configured_url(db: AsyncSession) -> str:
    """Tideline's address for links, "" when the integration isn't set up."""
    config = await load_config(db)
    return config.url if config else ""


def clean_url(value: str) -> str:
    value = (value or "").strip().rstrip("/")
    if not re.match(r"^https?://[^\s/?#]+(?:/[^\s?#]*)?$", value):
        raise ValueError("Tideline URL must start with http:// or https://, such as https://tideline.example.com")
    return value


def clean_token(value: str) -> str:
    value = (value or "").strip()
    if not TOKEN_RE.match(value):
        raise ValueError(
            "That is not a Tideline API token: those start with tdt_ and are shown once, when the token is made "
            "(Tideline → API tokens). If your browser filled this box in, clear it and paste the token."
        )
    return value


def source_name(host: Host) -> str:
    """The Tideline source a host's logs go to: its Slipway name, lowercased, in Tideline's characters."""
    name = re.sub(r"[^a-z0-9._-]+", "-", host.name.lower()).strip("-._")[:63] or "host"
    return name if SOURCE_RE.match(name) else "host-" + hashlib.sha256(host.name.encode()).hexdigest()[:8]


# On Unraid only /mnt and /boot survive a restart (the rest is in RAM), so an agent under a deploy root
# elsewhere would be gone after the next one.
UNRAID_APPDATA = "/mnt/user/appdata"


def agent_dir(host: Host) -> str:
    root = posixpath.normpath(host.deploy_root or "/opt/slipway")
    if (host.os_info or "").startswith("Unraid") and not any(
        root == top or root.startswith(top + "/") for top in ("/mnt", "/boot")
    ):
        root = UNRAID_APPDATA
    return posixpath.join(root, AGENT_DIR)


def instance_app(instance: Instance) -> str:
    """The ``app`` Tideline gives an instance's lines: its compose project, or the container's name."""
    if instance.build_source in (BuildSource.COMPOSE, BuildSource.APP):
        return instance.compose_project
    return instance.container_name


def search_url(url: str, source: str, app: str = "") -> str:
    """A Tideline search over one host's logs, or one instance's on it."""
    params = {"source": source, **({"app": app} if app else {})}
    return f"{url}/?{urlencode(params)}"


def instance_logs_url(url: str, instance: Instance) -> str:
    """The Tideline search of an instance's logs, "" when its host doesn't send logs (or there's no Tideline)."""
    host = instance.host
    if not url or host is None or not (host.log_agent or {}).get("enabled"):
        return ""
    return search_url(url, (host.log_agent or {}).get("source") or source_name(host), instance_app(instance))


# -------------------------------------------------------------------------- client


Transport = httpx.AsyncBaseTransport | None
# Tests swap this for an httpx.MockTransport.
transport_factory: Callable[[], Transport] = lambda: None  # noqa: E731


@dataclass(frozen=True)
class AgentFiles:
    compose: str
    vector: str

    def digest(self, url: str, source: str) -> str:
        """What an install depends on: the files, where they send and as which source."""
        h = hashlib.sha256()
        for part in (self.compose, self.vector, url, source):
            h.update(part.encode())
            h.update(b"\0")
        return h.hexdigest()


class TidelineClient:
    def __init__(self, config: TidelineConfig, *, transport: Transport = None) -> None:
        self._client = httpx.AsyncClient(
            base_url=config.url,
            headers={"Authorization": f"Bearer {config.token}", "User-Agent": "Slipway"},
            timeout=30,
            transport=transport if transport is not None else transport_factory(),
        )

    async def __aenter__(self) -> TidelineClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._client.aclose()

    async def _call(self, method: str, path: str, body: Any = None) -> httpx.Response:
        try:
            resp = await self._client.request(method, path, json=body)
        except httpx.HTTPError as exc:
            raise TidelineError(f"Could not reach Tideline ({type(exc).__name__}: {exc})") from exc
        if resp.status_code >= 400:
            try:
                message = str(resp.json().get("message") or resp.text[:200])
            except (ValueError, AttributeError):
                message = resp.text[:200] or resp.reason_phrase
            raise TidelineError(f"Tideline {method} {path}: {message}", resp.status_code)
        return resp

    async def agent_image(self) -> str:
        """The agent's image (``GET /api/agent``): checks the token is an editor's as well."""
        resp = await self._call("GET", "/api/agent")
        try:
            return str(resp.json().get("image") or "")
        except (ValueError, AttributeError) as exc:
            raise TidelineError("Tideline answered /api/agent with something other than JSON") from exc

    async def agent_files(self) -> AgentFiles:
        texts = []
        for name in FILES:
            resp = await self._call("GET", f"/agent/{name}")
            if not resp.text.strip():
                raise TidelineError(f"Tideline served an empty /agent/{name}")
            texts.append(resp.text)
        return AgentFiles(*texts)

    async def register(self, source: str, description: str) -> str:
        """Create the source if it's new and return a fresh ingest key for it."""
        resp = await self._call("POST", "/api/sources/register",
                                {"name": source, "key_label": KEY_LABEL, "description": description})
        try:
            key = str(resp.json().get("key") or "")
        except (ValueError, AttributeError) as exc:
            raise TidelineError("Tideline's answer to registering the source wasn't JSON") from exc
        if not key:
            raise TidelineError("Tideline registered the source but sent no ingest key")
        return key


async def check_connection(config: TidelineConfig) -> str:
    async with TidelineClient(config) as client:
        image = await client.agent_image()
    return f"Connected to Tideline at {config.url}" + (f"; its agent is {image.split('@')[0]}" if image else "")


# -------------------------------------------------------------------------- the agent on a host

_locks: dict[uuid.UUID, asyncio.Lock] = {}
_tasks: set[asyncio.Task[None]] = set()


def _lock(host_id: uuid.UUID) -> asyncio.Lock:
    return _locks.setdefault(host_id, asyncio.Lock())


def in_background(coro: Any) -> None:
    """Run ``coro`` after the request that started it (an install can take minutes while the image pulls)."""
    task = asyncio.create_task(coro)
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


def _env_file(url: str, key: str, source: str) -> str:
    return f"TIDELINE_URL={url}\nTIDELINE_KEY={key}\nTIDELINE_HOST={source}\n"


async def _save(host_id: uuid.UUID, **fields: Any) -> None:
    """Merge ``fields`` into the host's ``log_agent``, unless it was turned off meanwhile."""
    async with session_scope() as db:
        host = await db.get(Host, host_id)
        if host is None:
            return
        state = dict(host.log_agent or {})
        if not state.get("enabled") and fields.get("status") != REMOVING:
            return
        state.update(fields)
        host.log_agent = state
        flag_modified(host, "log_agent")
        await db.commit()


async def sync(host_id: uuid.UUID, *, force: bool = False) -> None:
    """Install or update the agent on one host whose toggle is on. Never raises: the result goes on the host."""
    async with _lock(host_id):
        try:
            await _sync(host_id, force=force)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # anything at all: shown on the host page
            log.warning("Tideline agent on host %s: %s", host_id, exc)
            await _save(host_id, status=FAILED, error=ssh.clip(str(exc), 1000), checked_at=utcnow().isoformat())


async def _sync(host_id: uuid.UUID, *, force: bool) -> None:
    async with session_scope() as db:
        host = await db.get(Host, host_id)
        if host is None or not (host.log_agent or {}).get("enabled"):
            return
        config = await load_config(db)
        if config is None:
            raise TidelineError("Tideline isn't set up: add it under Settings → Integrations")
        if not host.is_pinned:
            raise TidelineError(f"{host.name} hasn't been verified yet: run a connection check first")
        target = ssh.SSHTarget.from_host(host)
        source, folder = source_name(host), agent_dir(host)
        state = dict(host.log_agent or {})
        description = f"Docker host {host.name}, logs sent by Slipway's agent install"
        await db.commit()

    async with TidelineClient(config) as client:
        files = await client.agent_files()
        digest = files.digest(config.url, source)
        quoted = shlex.quote(folder)
        async with open_session(target) as remote:
            if not force and state.get("digest") == digest and state.get("folder") == folder:
                _, out = await remote.run(
                    f"docker inspect -f '{{{{.State.Running}}}}' {AGENT_CONTAINER} 2>/dev/null || true", timeout=60)
                if out.strip().endswith("true"):
                    await _save(host_id, status=RUNNING, error=None, source=source,
                                checked_at=utcnow().isoformat())
                    return
            await _save(host_id, status=INSTALLING, error=None)
            key = await client.register(source, description)
            redactor = ssh.Redactor()
            redactor.add(key)
            await remote.run(f"mkdir -p {quoted}/data && chmod 700 {quoted}", timeout=60)
            await remote.write_text(f"{folder}/compose.yaml", files.compose, mode=0o644)
            await remote.write_text(f"{folder}/vector.yaml", files.vector, mode=0o644)
            await remote.write_text(f"{folder}/.env", _env_file(config.url, key, source), mode=0o600)
            try:
                await remote.run(f"cd {quoted} && docker compose up -d --remove-orphans", timeout=INSTALL_TIMEOUT,
                                 scrub=redactor.scrub)
            except ssh.SSHError as exc:
                raise TidelineError(f"Starting the agent (docker compose up in {folder}) failed: {exc}") from exc
    now = utcnow().isoformat()
    await _save(host_id, status=RUNNING, error=None, source=source, folder=folder, digest=digest,
                installed_at=now, checked_at=now)


async def remove(host_id: uuid.UUID) -> None:
    """Stop the agent and remove its folder (with its ingest key). The source and its logs stay in Tideline."""
    async with _lock(host_id):
        async with session_scope() as db:
            host = await db.get(Host, host_id)
            if host is None:
                return
            state = dict(host.log_agent or {})
            folder = state.get("folder") or agent_dir(host)
            target = ssh.SSHTarget.from_host(host) if host.is_pinned else None
            await db.commit()
        error = None
        if target is not None:
            quoted = shlex.quote(folder)
            try:
                async with open_session(target) as remote:
                    await remote.run(
                        f"if [ -f {quoted}/compose.yaml ]; then cd {quoted} && docker compose down; fi; "
                        f"cd / && rm -rf {quoted}", timeout=300)
            except ssh.SSHError as exc:
                error = ssh.clip(str(exc), 1000)
        async with session_scope() as db:
            host = await db.get(Host, host_id)
            if host is None or (host.log_agent or {}).get("enabled"):
                return  # turned on again meanwhile: that install owns the state now
            host.log_agent = {"status": FAILED, "error": f"Couldn't remove the agent: {error}"} if error else {}
            flag_modified(host, "log_agent")
            await db.commit()


async def sync_all() -> None:
    """After the background host checks: bring every host that sends logs up to date, one at a time."""
    async with session_scope() as db:
        if await load_config(db) is None:
            return
        rows = (await db.execute(select(Host.id, Host.log_agent).where(Host.host_key.is_not(None)))).all()
    for host_id, state in rows:
        if (state or {}).get("enabled"):
            await sync(host_id)


def state_view(host: Host) -> dict[str, Any]:
    """What the host page shows about the agent."""
    state = dict(host.log_agent or {})
    return {
        "enabled": bool(state.get("enabled")), "status": state.get("status") or "", "error": state.get("error") or "",
        "source": state.get("source") or source_name(host), "folder": state.get("folder") or agent_dir(host),
        "installed_at": _when(state.get("installed_at")), "checked_at": _when(state.get("checked_at")),
    }


def _when(value: object) -> datetime | None:
    """A time kept in ``log_agent`` (ISO text), for the page."""
    try:
        return datetime.fromisoformat(value) if isinstance(value, str) and value else None
    except ValueError:
        return None

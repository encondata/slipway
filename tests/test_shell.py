"""The instance Shell: a WebSocket to `docker exec -it` in one of the instance's running containers, over SSH.

The host is a real in-process asyncssh server: it answers the containers listing as `docker ps` would, and runs a
fake container shell on the pseudo-terminal Slipway opens (it echoes input, reports resizes, and exits on
"exit"). The WebSocket is driven straight through the ASGI app, so the test's database and event loop are shared.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import shlex
from typing import Any

import asyncssh
import pytest
from sqlalchemy import select

from slipway.core.permissions import PERMISSION_DESCRIPTIONS, SYSTEM_ROLES, Perm
from slipway.db.session import get_sessionmaker
from slipway.models import AuditEvent, Host, Instance, Repository
from slipway.services import self_move
from slipway.services import shell as shells
from slipway.services.auth import SESSION_COOKIE
from tests.conftest import login, make_user

CONTAINERS = [
    {"Names": "web-prod-app-1", "Image": "web:1", "State": "running", "Status": "Up 1 hour", "Ports": "",
     "RunningFor": "1 hour ago"},
    {"Names": "web-prod-worker-1", "Image": "web:1", "State": "running", "Status": "Up 1 hour", "Ports": "",
     "RunningFor": "1 hour ago"},
    {"Names": "web-prod-migrate-1", "Image": "web:1", "State": "exited", "Status": "Exited (0)", "Ports": "",
     "RunningFor": "1 hour ago"},
]


class _Server(asyncssh.SSHServer):
    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        return password == "pw"


class FakeHost:
    """What ran on the host: each command, and each terminal's type, size and resizes."""

    def __init__(self) -> None:
        self.commands: list[str] = []
        self.terminals: list[dict[str, Any]] = []
        self.hung_up = asyncio.Event()

    async def handle(self, process: asyncssh.SSHServerProcess) -> None:
        words = shlex.split(process.command or "")
        assert words[:3] == ["exec", "/bin/sh", "-c"], process.command
        command = words[3]
        self.commands.append(command)
        if command.startswith("docker ps"):
            for row in CONTAINERS:
                process.stdout.write(json.dumps(row) + "\n")
            process.exit(0)
            return
        assert command.startswith("docker exec -it"), command
        term = {"command": command, "type": process.term_type, "size": process.term_size[:2], "resizes": []}
        self.terminals.append(term)
        process.stdout.write("$ ")
        try:
            while True:
                try:
                    data = await process.stdin.read(1024)
                except asyncssh.TerminalSizeChanged as exc:
                    term["resizes"].append((exc.width, exc.height))
                    process.stdout.write(f"[size {exc.width}x{exc.height}]")
                    continue
                if not data:
                    break
                if data.strip() == "exit":
                    process.exit(7)
                    return
                process.stdout.write(data.upper())
        except (asyncssh.BreakReceived, asyncssh.SignalReceived, asyncssh.Error, OSError):
            pass
        self.hung_up.set()
        process.exit(0)


@pytest.fixture
async def fake_host():
    fake = FakeHost()
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    server = await asyncssh.create_server(_Server, "127.0.0.1", 0, server_host_keys=[host_key],
                                          process_factory=fake.handle, line_editor=False)
    fake.port = server.sockets[0].getsockname()[1]
    fake.host_key = host_key.export_public_key("openssh").decode().strip()
    yield fake
    server.close()
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(server.wait_closed(), 5)


async def _instance(fake: FakeHost, *, status: str = "running", build_source: str = "compose") -> Instance:
    async with get_sessionmaker()() as db:
        host = Host(name="prod-01", hostname="127.0.0.1", port=fake.port, username="deploy", auth_method="password",
                    password="pw", host_key=fake.host_key, metrics={})
        repo = Repository(github_id=42, full_name="acme/web", owner="acme", name="web",
                          html_url="https://github.com/acme/web", detected_config={})
        inst = Instance(name="web", slug="web-prod", branch="main", host=host, repository=repo, env={}, ports=[],
                        volumes=[], status=status, build_source=build_source)
        db.add(inst)
        await db.commit()
        return inst


class WS:
    """A WebSocket client that drives the ASGI app in this event loop."""

    def __init__(self, app, path: str, headers: dict[str, str]) -> None:
        self.app, self.path, self.headers = app, path, headers
        self.to_app: asyncio.Queue = asyncio.Queue()
        self.from_app: asyncio.Queue = asyncio.Queue()
        self.task: asyncio.Task | None = None

    async def __aenter__(self) -> WS:
        path, _, query = self.path.partition("?")
        scope = {
            "type": "websocket", "asgi": {"version": "3.0"}, "scheme": "ws", "http_version": "1.1",
            "path": path, "raw_path": path.encode(), "query_string": query.encode(), "root_path": "",
            "headers": [(k.lower().encode(), v.encode()) for k, v in {"host": "testserver", **self.headers}.items()],
            "client": ("127.0.0.1", 5000), "server": ("testserver", 80), "subprotocols": [], "state": {},
        }
        await self.to_app.put({"type": "websocket.connect"})
        self.task = asyncio.create_task(self.app(scope, self.to_app.get, self.from_app.put))
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.to_app.put({"type": "websocket.disconnect", "code": 1000})
        assert self.task is not None
        await asyncio.wait_for(self.task, 10)

    async def next(self) -> dict[str, Any]:
        return await asyncio.wait_for(self.from_app.get(), 10)

    async def send(self, frame: dict[str, Any]) -> None:
        await self.to_app.put({"type": "websocket.receive", "text": json.dumps(frame)})

    async def accepted(self) -> None:
        assert (await self.next())["type"] == "websocket.accept"

    async def message(self) -> dict[str, Any]:
        """The next JSON message from Slipway, skipping terminal output."""
        while True:
            event = await self.next()
            if event["type"] == "websocket.send" and event.get("text") is not None:
                return json.loads(event["text"])
            if event["type"] == "websocket.close":
                raise AssertionError(f"closed with {event.get('code')} before a message")

    async def output_until(self, text: str) -> str:
        seen = ""
        while text not in seen:
            event = await self.next()
            assert event["type"] == "websocket.send", event
            if event.get("bytes") is not None:
                seen += event["bytes"].decode()
        return seen

    async def closed(self) -> int:
        while True:
            event = await self.next()
            if event["type"] == "websocket.close":
                return event.get("code", 1000)


async def _signed_in(client, email: str = "admin@example.com", roles: list[str] | None = None) -> dict[str, str]:
    await make_user(email, roles)
    await login(client, email)
    return {"cookie": f"{SESSION_COOKIE}={client.cookies[SESSION_COOKIE]}", "origin": "http://testserver"}


async def test_shell_runs_docker_exec_on_a_terminal_and_passes_keys_and_resizes(app, client, fake_host):
    inst = await _instance(fake_host)
    headers = await _signed_in(client)
    path = f"/api/v1/instances/{inst.id}/shell?container=web-prod-worker-1&cols=120&rows=40"
    async with WS(app, path, headers) as ws:
        await ws.accepted()
        await ws.output_until("$ ")
        await ws.send({"type": "input", "data": "ls\r"})
        assert "LS" in await ws.output_until("LS")
        await ws.send({"type": "resize", "cols": 9999, "rows": 50})  # clamped to the limits
        await ws.output_until("[size 500x50]")
        await ws.send({"type": "input", "data": "exit"})
        assert await ws.message() == {"type": "exit", "status": 7}
        assert await ws.closed() == 1000

    term = fake_host.terminals[0]
    assert term["type"] == "xterm-256color" and term["size"] == (120, 40) and term["resizes"] == [(500, 50)]
    assert shlex.split(term["command"])[:6] == ["docker", "exec", "-it", "-e", "TERM=xterm-256color", "web-prod-worker-1"]
    assert fake_host.commands[0].startswith("docker ps")  # the container was checked first
    async with get_sessionmaker()() as db:
        event = await db.scalar(select(AuditEvent).where(AuditEvent.action == "instance.shell"))
    assert event is not None and event.target_id == str(inst.id)
    assert event.details == {"container": "web-prod-worker-1", "host": "prod-01"}


async def test_leaving_the_page_hangs_the_terminal_up(app, client, fake_host):
    inst = await _instance(fake_host)
    headers = await _signed_in(client)
    async with WS(app, f"/api/v1/instances/{inst.id}/shell?container=web-prod-app-1", headers) as ws:
        await ws.accepted()
        await ws.output_until("$ ")
    await asyncio.wait_for(fake_host.hung_up.wait(), 10)


@pytest.mark.parametrize("container, text", [
    ("web-prod-migrate-1", "isn't one of web's running containers (web-prod-app-1, web-prod-worker-1)"),
    ("other-instance-db", "isn't one of web's running containers"),
    ("", "Choose a container"),
])
async def test_only_the_instances_running_containers(app, client, fake_host, container, text):
    inst = await _instance(fake_host)
    headers = await _signed_in(client)
    async with WS(app, f"/api/v1/instances/{inst.id}/shell?container={container}", headers) as ws:
        await ws.accepted()
        msg = await ws.message()
        assert msg["type"] == "error" and text in msg["message"]
        assert await ws.closed() == shells.CLOSE_REFUSED
    assert fake_host.terminals == []


async def test_shell_needs_its_permission(app, client, fake_host):
    inst = await _instance(fake_host)
    await make_user("admin@example.com")  # the first user is the admin
    headers = await _signed_in(client, "dev@example.com", ["developer"])
    async with WS(app, f"/api/v1/instances/{inst.id}/shell?container=web-prod-app-1", headers) as ws:
        await ws.accepted()
        assert (await ws.message())["message"] == "Missing permission: instances:shell"
        assert await ws.closed() == shells.CLOSE_FORBIDDEN
    assert fake_host.commands == []
    r = await client.get(f"/instances/{inst.id}/shell")
    assert r.status_code == 403
    r = await client.get(f"/instances/{inst.id}")
    assert f"/instances/{inst.id}/shell" not in r.text


async def test_a_cookie_from_another_site_is_refused(app, client, fake_host):
    inst = await _instance(fake_host)
    headers = await _signed_in(client)
    async with WS(app, f"/api/v1/instances/{inst.id}/shell?container=web-prod-app-1",
                  {**headers, "origin": "https://evil.example"}) as ws:
        event = await ws.next()
        assert event["type"] == "websocket.close" and event["code"] == shells.CLOSE_FORBIDDEN
    assert fake_host.commands == []


async def test_signed_out_and_unknown_instance(app, client, fake_host):
    inst = await _instance(fake_host)
    async with WS(app, f"/api/v1/instances/{inst.id}/shell?container=web-prod-app-1", {"origin": "http://testserver"}) as ws:
        await ws.accepted()
        assert (await ws.message())["message"] == "Sign in again to open a shell"
        assert await ws.closed() == shells.CLOSE_UNAUTHENTICATED
    headers = await _signed_in(client)
    async with WS(app, "/api/v1/instances/00000000-0000-0000-0000-000000000000/shell?container=x", headers) as ws:
        await ws.accepted()
        assert (await ws.message())["message"] == "Instance not found"


async def test_not_deployed_yet_and_frozen(app, client, fake_host, monkeypatch):
    inst = await _instance(fake_host, status="created")
    headers = await _signed_in(client)
    async with WS(app, f"/api/v1/instances/{inst.id}/shell?container=web-prod-app-1", headers) as ws:
        await ws.accepted()
        assert (await ws.message())["message"] == "web isn't deployed yet"
    monkeypatch.setattr(self_move, "_frozen_reason", "Slipway is moving to another host")
    async with WS(app, f"/api/v1/instances/{inst.id}/shell?container=web-prod-app-1", headers) as ws:
        await ws.accepted()
        assert (await ws.message())["message"] == "Slipway is moving to another host"
    assert fake_host.commands == []


async def test_idle_shell_is_closed(app, client, fake_host, monkeypatch):
    inst = await _instance(fake_host)
    headers = await _signed_in(client)
    real_bridge = shells.bridge
    monkeypatch.setattr(shells, "bridge", lambda ws, process: real_bridge(ws, process, idle=0.3))
    async with WS(app, f"/api/v1/instances/{inst.id}/shell?container=web-prod-app-1", headers) as ws:
        await ws.accepted()
        assert await ws.message() == {"type": "error", "message": shells.IDLE_TEXT}
        assert await ws.closed() == shells.CLOSE_IDLE
    await asyncio.wait_for(fake_host.hung_up.wait(), 10)


async def test_shell_page_and_links(admin_client, fake_host):
    inst = await _instance(fake_host)
    r = await admin_client.get(f"/instances/{inst.id}/shell?container=web-prod-app-1")
    assert r.status_code == 200
    assert 'data-container="web-prod-app-1"' in r.text and "/static/vendor/xterm/xterm.js" in r.text
    r = await admin_client.get(f"/instances/{inst.id}")
    assert f'href="/instances/{inst.id}/shell"' in r.text and f'data-shell="/instances/{inst.id}/shell"' in r.text
    r = await admin_client.get("/static/vendor/xterm/xterm.js")
    assert r.status_code == 200


def test_helpers():
    out = "\n".join([json.dumps(c) for c in CONTAINERS] + ["not json", json.dumps({"Names": "a,b", "State": "running"})])
    assert shells.running_containers(out) == ["web-prod-app-1", "web-prod-worker-1", "a"]
    assert shells.clamp_size("x", None) == (80, 24)
    assert shells.clamp_size(1, 1000) == (shells.MIN_COLS, shells.MAX_ROWS)
    assert shells.clamp_size(True, 30) == (80, 30)
    cmd = shells.exec_command("a'b; rm -rf /")
    assert shlex.split(cmd)[5] == "a'b; rm -rf /"


def test_permission_is_described_and_held_by_maintainers_only():
    assert "privileged" in PERMISSION_DESCRIPTIONS[Perm.INSTANCES_SHELL]
    holders = {name for name, spec in SYSTEM_ROLES.items() if Perm.INSTANCES_SHELL in spec["permissions"]}
    assert holders == {"maintainer"}  # and admin, through "*"

"""The host page's Ports in use card: GET /hosts/{id}/ports, read live and matched to instances and environments."""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager

import pytest

from slipway.api.v1 import hosts as hosts_api
from slipway.db.session import get_sessionmaker
from slipway.models import Environment, Host, Instance, Repository, Role
from slipway.services import ports, ssh
from tests.conftest import login, make_user
from tests.test_deployer import FakeRemote, _connect

WEB_ID = uuid.UUID("00000000-0000-0000-0000-0000000000a1")

SCAN = "\n".join([
    "proc tcp 00000000:0016",  # 22: sshd
    "proc tcp 00000000:1F90",  # 8080: docker-proxy for web, so not a process row
    "proc tcp6 00000000000000000000000000000000:0016",  # 22 again on IPv6
    "proc udp 00000000:0035",  # 53
    "proc tcp 00000000:15B3",  # 5555: the host-network instance's socket
    f"docker\t{WEB_ID}\t\tslipway-web\t0.0.0.0:8080->3000/tcp, [::]:8080->3000/tcp",
    "docker\t\tslipway-uat-blue\tslipway-uat-blue-app-1\t0.0.0.0:9000->80/tcp",
    "docker\t\t\tblog\t0.0.0.0:2368->2368/tcp, [::]:2368->2368/tcp, 9100/tcp",
    "docker\t\tmedia\tmedia-rtp-1\t0.0.0.0:6000-6001->7000-7001/udp",
    "permission denied while trying to connect to the Docker daemon socket",
])


def test_scan_usage_dedupes_and_keeps_ranges():
    sockets, published = ports.scan_usage(SCAN)
    assert sockets == {(22, "tcp"), (8080, "tcp"), (53, "udp"), (5555, "tcp")}
    assert [(p.name, p.first, p.last, p.protocol, p.container) for p in published] == [
        ("blog", 2368, 2368, "tcp", 2368), ("media-rtp-1", 6000, 6001, "udp", 7000),
        ("slipway-web", 8080, 8080, "tcp", 3000), ("slipway-uat-blue-app-1", 9000, 9000, "tcp", 80),
    ]
    assert published[2].label == str(WEB_ID) and published[3].project == "slipway-uat-blue"


async def _seed(*, pinned: bool = True) -> Host:
    async with get_sessionmaker()() as db:
        host = Host(name="prod-01", hostname="10.0.0.1", username="deploy",
                    host_key="ssh-ed25519 AAAA" if pinned else None, metrics={})
        repo = Repository(github_id=42, full_name="acme/web", owner="acme", name="web",
                          html_url="https://github.com/acme/web", detected_config={})
        db.add_all([host, repo])
        await db.flush()
        common = dict(host_id=host.id, repository=repo, branch="main")
        web = Instance(id=WEB_ID, name="web", slug="web", status="running", build_source="dockerfile",
                       ports=[{"host": 8080, "container": 3000, "protocol": "tcp"}], **common)
        shop = Instance(name="shop", slug="shop", status="stopped", build_source="compose",
                        published_ports=[{"service": "web", "container": 80, "protocol": "tcp", "host": 8081,
                                          "declared": 8080}], **common)
        hostnet = Instance(name="metrics", slug="metrics", status="running", build_source="compose",
                           published_ports=[{"service": "exporter", "container": 5555, "protocol": "tcp", "host": 5555}],
                           **common)
        fresh = Instance(name="draft", slug="draft", status="created", build_source="dockerfile",
                         ports=[{"host": 7070, "container": 80, "protocol": "tcp"}], **common)
        env = Environment(name="uat", repository=repo, branch="main", data_mode="slot")
        db.add_all([web, shop, hostnet, fresh, env])
        await db.flush()
        blue = Instance(name="uat-blue", slug="uat-blue", status="running", build_source="app", environment_id=env.id,
                        slot="blue", published_ports=[{"service": "app", "container": 80, "protocol": "tcp", "host": 9000}],
                        **common)
        db.add(blue)
        await db.flush()
        env.active_slot_id = blue.id
        await db.commit()
        return host


@pytest.fixture
def remote(monkeypatch):
    fake = FakeRemote(responses={"/proc/net": SCAN})
    monkeypatch.setattr(hosts_api, "open_session", _connect(fake))
    return fake


def _by_port(rows):
    return {(r["port"], r["protocol"], r["kind"]): r for r in rows}


async def test_ports_live_with_instances_and_environments(admin_client, remote):
    host = await _seed()
    r = await admin_client.get(f"/api/v1/hosts/{host.id}/ports")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["live"] is True and data["warning"] is None
    assert remote.commands == [ports.SCAN_COMMAND]
    rows = data["ports"]
    assert [(x["port"], x["protocol"], x["kind"]) for x in rows] == [
        (22, "tcp", "process"), (53, "udp", "process"), (2368, "tcp", "container"), (5555, "tcp", "instance"),
        (6000, "udp", "container"), (8080, "tcp", "instance"), (8081, "tcp", "instance"), (9000, "tcp", "instance"),
    ]
    got = _by_port(rows)
    web = got[(8080, "tcp", "instance")]
    assert web["live"] and web["instance"]["name"] == "web" and web["container_port"] == 3000
    assert web["environment"] is None and web["container"] == "slipway-web"
    shop = got[(8081, "tcp", "instance")]
    assert not shop["live"] and shop["instance"]["name"] == "shop" and shop["declared"] == 8080
    assert shop["service"] == "web"
    metrics = got[(5555, "tcp", "instance")]
    assert metrics["live"] and metrics["instance"]["name"] == "metrics"  # open socket, no published port
    blue = got[(9000, "tcp", "instance")]
    assert blue["live"] and blue["instance"]["name"] == "uat-blue" and blue["service"] == "app"
    assert blue["environment"]["name"] == "uat" and blue["environment"]["slot"] == "blue"
    assert blue["environment"]["active"] is True and blue["environment"]["deleted"] is False
    rtp = got[(6000, "udp", "container")]
    assert rtp["port_end"] == 6001 and rtp["project"] == "media" and rtp["instance"] is None
    assert got[(2368, "tcp", "container")]["container"] == "blog"
    assert all(x["port"] != 7070 for x in rows)  # never deployed, so it holds nothing


async def test_ports_hide_instances_and_environments_without_permission(client, remote):
    await make_user("admin@example.com")
    async with get_sessionmaker()() as db:
        db.add(Role(name="host-viewer", description="", permissions=["hosts:read"]))
        await db.commit()
    await make_user("ops@example.com", roles=["host-viewer"])
    host = await _seed()
    await login(client, "ops@example.com")
    r = await client.get(f"/api/v1/hosts/{host.id}/ports")
    assert r.status_code == 200, r.text
    got = _by_port(r.json()["ports"])
    blue = got[(9000, "tcp", "instance")]
    assert blue["instance"] is None and blue["environment"] is None and blue["container"] is None
    assert blue["service"] is None
    assert got[(2368, "tcp", "container")]["container"] is None


async def test_ports_of_an_unverified_host_are_the_recorded_ones(admin_client, remote):
    host = await _seed(pinned=False)
    data = (await admin_client.get(f"/api/v1/hosts/{host.id}/ports")).json()
    assert data["live"] is False and "Verify the connection" in data["warning"]
    assert remote.commands == []
    assert [(x["port"], x["live"]) for x in data["ports"]] == [(5555, False), (8080, False), (8081, False), (9000, False)]


async def test_ports_when_the_host_cannot_be_reached(admin_client, monkeypatch):
    @asynccontextmanager
    async def refuse(target):
        raise ssh.SSHError("Connection refused")
        yield  # pragma: no cover

    monkeypatch.setattr(hosts_api, "open_session", refuse)
    host = await _seed()
    data = (await admin_client.get(f"/api/v1/hosts/{host.id}/ports")).json()
    assert data["live"] is False and data["warning"].startswith("Could not read the host: Connection refused")
    assert len(data["ports"]) == 4


async def test_host_page_has_the_ports_card(admin_client, remote):
    host = await _seed()
    page = (await admin_client.get(f"/hosts/{host.id}")).text
    assert "Ports in use" in page
    assert f'data-load="/api/v1/hosts/{host.id}/ports" data-render="host_ports"' in page
    assert "data-can-environments" in page

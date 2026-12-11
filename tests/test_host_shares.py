"""Network shares on a host (services/shares.py): NFS and SMB shares as Docker volumes, from the host page."""

from __future__ import annotations

import json
import re
import shlex
import uuid

import pytest

from sqlalchemy import select

from slipway.api.v1 import hosts as hosts_api
from slipway.db.session import get_sessionmaker
from slipway.models import AuditEvent, Host, Instance, Repository, Role
from slipway.services import shares
from tests.conftest import login, make_user
from tests.test_deployer import FakeRemote, _connect

PASSWORD = "s3cret, with spaces"  # a comma and spaces: both must survive the trip and never show
WEB_ID = uuid.UUID("00000000-0000-0000-0000-0000000000b1")

# ---------------------------------------------------------------------- reading what people type


@pytest.mark.parametrize("text,expected", [
    ("//nas.local/media", ("nas.local", "media")),
    ("\\\\nas\\media\\movies", ("nas", "media/movies")),
    ("smb://192.168.1.10/Media Library/", ("192.168.1.10", "Media Library")),
    ("CIFS://nas//media", ("nas", "media")),
])
def test_smb_addresses_as_people_paste_them(text, expected):
    assert shares.parse_source("smb", text) == expected


@pytest.mark.parametrize("text,expected", [
    ("nas.local:/mnt/user/media", ("nas.local", "/mnt/user/media")),
    ("nfs://nas/srv//media/", ("nas", "/srv/media")),
    ("[fd00::10]:/export", ("[fd00::10]", "/export")),
    ("10.0.0.5:/", ("10.0.0.5", "/")),
])
def test_nfs_exports_as_people_paste_them(text, expected):
    assert shares.parse_source("nfs", text) == expected


@pytest.mark.parametrize("kind,text,message", [
    ("nfs", "nas.local/srv/media", "server:/path"),
    ("nfs", "nas.local:srv", "starting with /"),
    ("smb", "//nas.local", "Name the share"),
    ("smb", "//nas local/media", "isn't a host name"),
    ("smb", "", "Enter the share's address"),
])
def test_bad_addresses_say_what_to_write(kind, text, message):
    with pytest.raises(shares.ShareError, match=message):
        shares.parse_source(kind, text)


def test_smb_options_carry_the_login_and_owner():
    spec = shares.build({"kind": "smb", "source": "//nas/media/movies", "username": "jim", "password": PASSWORD,
                         "domain": "HOME", "version": "3.0", "uid": 99, "gid": "100", "extra_options": "noatime"})
    assert spec.name == "movies" and spec.device == "//nas/media/movies"
    assert spec.options() == ("addr=nas,username=jim,password=s3cret,, with spaces,domain=HOME,vers=3.0,rw,"
                              "uid=99,gid=100,noatime")
    assert PASSWORD not in repr(spec)


def test_a_domain_account_as_windows_writes_it():
    spec = shares.build({"kind": "smb", "source": "//nas/media", "username": "HOME\\jim", "password": "pw"})
    assert (spec.domain, spec.username) == ("HOME", "jim")
    assert spec.options() == "addr=nas,username=jim,password=pw,domain=HOME,rw"


def test_guest_smb_and_auto_version():
    spec = shares.build({"kind": "smb", "source": "//nas/public", "read_only": True})
    assert spec.options() == "addr=nas,guest,ro"


def test_nfs_options_ignore_an_owner():
    spec = shares.build({"kind": "nfs", "source": "nas:/srv/media", "name": "nas-media", "uid": 1000})
    assert (spec.name, spec.device, spec.source) == ("nas-media", ":/srv/media", "nas:/srv/media")
    assert spec.options() == "addr=nas,nfsvers=4,rw"


@pytest.mark.parametrize("body,message", [
    ({"kind": "ftp", "source": "x"}, "Pick NFS or SMB"),
    ({"kind": "nfs", "source": "nas:/x", "version": "5"}, "NFS version"),
    ({"kind": "smb", "source": "//nas/x", "username": "jim"}, "password"),
    ({"kind": "smb", "source": "//nas/x", "username": "a,b", "password": "p"}, "user name"),
    ({"kind": "smb", "source": "//nas/x", "domain": "HOME"}, "domain goes with a user name"),
    ({"kind": "smb", "source": "//nas/x", "username": "u", "password": "a\nb"}, "line break"),
    ({"kind": "nfs", "source": "nas:/x", "name": "-bad"}, "volume name"),
    ({"kind": "smb", "source": "//nas/x", "uid": "me"}, "uid is a number"),
    ({"kind": "smb", "source": "//nas/x", "extra_options": "password=x"}, "own field"),
    ({"kind": "smb", "source": "//nas/x", "extra_options": "noatime;reboot"}, "isn't a mount option"),
])
def test_bad_forms_are_refused(body, message):
    with pytest.raises(shares.ShareError, match=message):
        shares.build(body)


# ---------------------------------------------------------------------- reading what Docker says


def test_mask_hides_passwords_docker_echoes():
    said = ("error while mounting volume: failed to mount local volume: mount //nas/media:/var/lib/docker/volumes/"
            "media/_data, data: addr=10.0.0.2,username=jim,password=s3cret,, with spaces,vers=3.0: permission denied")
    masked = shares.mask(said)
    assert "s3cret" not in masked and "with spaces" not in masked
    assert "password=•••,vers=3.0: permission denied" in masked
    assert shares.mask("password=last: no such device") == "password=•••: no such device"
    assert shares.mask("it was hunter22 all along", "hunter22") == "it was ••• all along"


def test_failures_are_explained_without_the_password():
    output = ("docker: Error response from daemon: error while mounting volume '/var/lib/docker/volumes/media/_data': "
              "failed to mount local volume: mount //nas/media:/var/lib/docker/volumes/media/_data, "
              f"data: addr=10.0.0.2,username=jim,password={PASSWORD.replace(',', ',,')},rw: permission denied.")
    msg = shares.explain_failure("smb", output, secrets=(PASSWORD,))
    assert msg.startswith("The server refused the login") and "s3cret" not in msg
    nfs = shares.explain_failure("nfs", "mount.nfs: access denied by server", client="10.0.0.1")
    assert "allows 10.0.0.1" in nfs
    assert shares.explain_failure("nfs", "something odd") == "The share didn't mount: something odd"
    assert "cifs-utils" in shares.explain_failure("smb", "...: no such device")


VOLUMES = [
    {"Name": "media", "Driver": "local", "Labels": {"slipway.share": "smb"}, "CreatedAt": "2026-12-10T10:00:00Z",
     "Options": {"type": "cifs", "device": "//nas/media", "o": f"addr=nas,username=jim,password={PASSWORD},rw"}},
    {"Name": "backups", "Driver": "local", "Labels": None,
     "Options": {"type": "nfs", "device": ":/srv/backups", "o": "addr=10.0.0.9,nfsvers=4.1,ro"}},
    {"Name": "pgdata", "Driver": "local", "Labels": {}, "Options": None},
    {"Name": "bind", "Driver": "local", "Labels": {}, "Options": {"type": "none", "device": "/mnt/x", "o": "bind"}},
]


def _list_output(volumes=VOLUMES, containers=("web\trunning\t\t\tmedia,/srv/app",)):
    return json.dumps(volumes) + "\n--slipway-shares--\n" + "\n".join(containers)


def test_parse_list_keeps_only_shares_and_masks_them():
    found, containers = shares.parse_list(_list_output())
    assert [s["name"] for s in found] == ["backups", "media"]
    backups, media = found
    assert backups == {**backups, "kind": "nfs", "source": "10.0.0.9:/srv/backups", "version": "4.1",
                       "read_only": True, "managed": False}
    assert media["kind"] == "smb" and media["source"] == "//nas/media" and media["username"] == "jim"
    assert media["managed"] and "s3cret" not in json.dumps(found)
    assert containers[0].mounts == ("media", "/srv/app")


def test_parse_list_says_when_docker_is_off_limits():
    with pytest.raises(shares.ShareError, match="docker group"):
        shares.parse_list("permission denied while trying to connect to the Docker daemon socket\n--slipway-shares--\n")


def test_parse_test_reads_df_and_the_count():
    result = shares.parse_test("//nas/media 3865470976 1288490188 2576980788 34% /share\nentries 14\n")
    assert result.as_dict() == {"size": 3865470976 * 1024, "used": 1288490188 * 1024, "free": 2576980788 * 1024,
                                "entries": 14}
    assert result.summary("media") == "media mounted: 2.4 TiB free of 3.6 TiB, 14 items at the top"


# ---------------------------------------------------------------------- the API, against a fake Docker


class FakeDocker(FakeRemote):
    """Keeps volumes as Docker would, for the commands services/shares.py sends."""

    def __init__(self, *, mount_error: str = "", containers: tuple[str, ...] = ()):
        super().__init__()
        self.volumes: dict[str, dict] = {v["Name"]: v for v in json.loads(json.dumps(VOLUMES))}
        self.mount_error = mount_error
        self.containers = list(containers)
        self.stdin: list[str] = []

    async def run(self, command, *, check=True, on_line=None, timeout=None, input=None, scrub=None):
        self.commands.append(command)
        if input is not None:
            self.stdin.append(input)
        if command == shares.LIST_COMMAND:
            return 0, _list_output(list(self.volumes.values()), self.containers)
        if command.startswith("docker volume inspect "):
            name = shlex.split(command)[3]
            return 0, "taken" if name in self.volumes else "free"
        if command.startswith("docker volume create "):
            args = shlex.split(command.replace('"o=$(cat)"', "o=STDIN"))
            opts = dict(a.split("=", 1) for a in args[args.index("--driver") + 2:-1] if "=" in a and a != "--opt")
            opts["o"] = input
            label = args[args.index("--label") + 1].split("=", 1)
            self.volumes[args[-1]] = {"Name": args[-1], "Driver": "local", "Labels": {label[0]: label[1]},
                                      "Options": opts}
            return 0, args[-1]
        if command.startswith("docker run "):
            if self.mount_error:
                return 125, self.mount_error
            return 0, "//nas/media 1048576 524288 524288 50% /share\nentries 3\n"
        if command.startswith("docker volume rm "):
            self.volumes.pop(shlex.split(command)[3], None)
            return 0, ""
        raise AssertionError(f"unexpected command {command}")


async def _seed(*, pinned: bool = True) -> Host:
    async with get_sessionmaker()() as db:
        host = Host(name="tower", hostname="10.0.0.1", username="root", lan_address="10.0.0.1",
                    host_key="ssh-ed25519 AAAA" if pinned else None, metrics={})
        repo = Repository(github_id=42, full_name="acme/web", owner="acme", name="web",
                          html_url="https://github.com/acme/web", detected_config={})
        db.add_all([host, repo])
        await db.flush()
        db.add(Instance(id=WEB_ID, name="web", slug="web", status="running", build_source="compose", host_id=host.id,
                        repository=repo, branch="main"))
        await db.commit()
        return host


@pytest.fixture
def docker(monkeypatch):
    fake = FakeDocker(containers=("slipway-web-app-1\trunning\t\tslipway-web\tmedia", "old\texited\t\t\tbackups"))
    monkeypatch.setattr(hosts_api, "open_session", _connect(fake))
    return fake


async def test_list_shows_shares_and_who_uses_them(admin_client, docker):
    host = await _seed()
    r = await admin_client.get(f"/api/v1/hosts/{host.id}/shares")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["live"] and data["warning"] is None and data["client"] == "10.0.0.1"
    by_name = {s["name"]: s for s in data["shares"]}
    assert set(by_name) == {"backups", "media"}
    media = by_name["media"]
    assert media["used_by"] == [{"container": "slipway-web-app-1", "state": "running",
                                 "instance": {"id": str(WEB_ID), "name": "web"}}]
    assert "external: true" in media["snippet"] and "s3cret" not in r.text
    assert by_name["backups"]["used_by"][0]["state"] == "exited"


async def test_list_without_instances_read_counts_only(client, docker):
    await make_user("admin@example.com")
    async with get_sessionmaker()() as db:
        db.add(Role(name="host-viewer", description="", permissions=["hosts:read"]))
        await db.commit()
    await make_user("ops@example.com", roles=["host-viewer"])
    host = await _seed()
    await login(client, "ops@example.com")
    media = next(s for s in (await client.get(f"/api/v1/hosts/{host.id}/shares")).json()["shares"]
                 if s["name"] == "media")
    assert media["in_use"] == 1 and media["used_by"][0]["container"] is None
    r = await client.post(f"/api/v1/hosts/{host.id}/shares", json={"kind": "nfs", "source": "nas:/x"})
    assert r.status_code == 403


async def test_list_of_an_unverified_host_reads_nothing(admin_client, docker):
    host = await _seed(pinned=False)
    data = (await admin_client.get(f"/api/v1/hosts/{host.id}/shares")).json()
    assert not data["live"] and "Verify the connection" in data["warning"] and docker.commands == []


async def test_add_creates_tests_and_audits(admin_client, docker):
    host = await _seed()
    r = await admin_client.post(f"/api/v1/hosts/{host.id}/shares", json={
        "kind": "smb", "source": "\\\\nas\\movies", "username": "jim", "password": PASSWORD, "uid": 99, "gid": 100})
    assert r.status_code == 201, r.text
    data = r.json()
    assert data["name"] == "movies" and data["source"] == "//nas/movies"
    assert data["message"] == "Added movies mounted: 512 MiB free of 1 GiB, 3 items at the top"
    vol = docker.volumes["movies"]
    assert vol["Labels"] == {"slipway.share": "smb"}
    assert vol["Options"]["type"] == "cifs" and vol["Options"]["device"] == "//nas/movies"
    assert vol["Options"]["o"] == "addr=nas,username=jim,password=s3cret,, with spaces,rw,uid=99,gid=100"
    # The password went on stdin only.
    assert docker.stdin == [vol["Options"]["o"]]
    assert not any("s3cret" in c for c in docker.commands)
    assert any(c.startswith("docker run ") and "movies:/share:ro" in c for c in docker.commands)
    async with get_sessionmaker()() as db:
        entry = await db.scalar(select(AuditEvent).where(AuditEvent.action == "host.share_add"))
    assert "//nas/movies" in entry.summary and "s3cret" not in json.dumps(entry.details)


async def test_add_that_does_not_mount_is_removed_again(admin_client, monkeypatch):
    fake = FakeDocker(mount_error=(
        "docker: Error response from daemon: error while mounting volume '/var/lib/docker/volumes/movies/_data': "
        "failed to mount local volume: mount //nas/movies:/var/lib/docker/volumes/movies/_data, data: "
        f"addr=nas,username=jim,password={PASSWORD.replace(',', ',,')},rw: permission denied."))
    monkeypatch.setattr(hosts_api, "open_session", _connect(fake))
    host = await _seed()
    r = await admin_client.post(f"/api/v1/hosts/{host.id}/shares", json={
        "kind": "smb", "source": "//nas/movies", "username": "jim", "password": PASSWORD})
    assert r.status_code == 400
    detail = r.json()["detail"]
    assert detail.startswith("The server refused the login") and detail.endswith("Nothing was added.")
    assert "s3cret" not in r.text and "with spaces" not in r.text
    assert "movies" not in fake.volumes and fake.commands[-1] == "docker volume rm movies"


async def test_add_refuses_a_name_in_use_and_bad_input(admin_client, docker):
    host = await _seed()
    r = await admin_client.post(f"/api/v1/hosts/{host.id}/shares", json={"kind": "nfs", "source": "nas:/media"})
    assert r.status_code == 409 and "already has a volume named media" in r.json()["detail"]
    r = await admin_client.post(f"/api/v1/hosts/{host.id}/shares", json={"kind": "nfs", "source": "nas/media"})
    assert r.status_code == 400 and "server:/path" in r.json()["detail"]
    assert not any(c.startswith("docker volume create") for c in docker.commands)


async def test_test_reports_what_it_found(admin_client, docker):
    host = await _seed()
    r = await admin_client.post(f"/api/v1/hosts/{host.id}/shares/media/test")
    assert r.status_code == 200, r.text
    assert r.json()["message"] == "media mounted: 512 MiB free of 1 GiB, 3 items at the top"
    docker.mount_error = "mount.nfs: Connection timed out"
    r = await admin_client.post(f"/api/v1/hosts/{host.id}/shares/backups/test")
    assert r.status_code == 400 and r.json()["detail"].startswith("The server didn't answer in time")


async def test_remove_only_unused_shares(admin_client, docker):
    host = await _seed()
    r = await admin_client.delete(f"/api/v1/hosts/{host.id}/shares/media")
    assert r.status_code == 409 and "slipway-web-app-1" in r.json()["detail"]
    r = await admin_client.delete(f"/api/v1/hosts/{host.id}/shares/pgdata")  # a plain volume: never removed here
    assert r.status_code == 404
    r = await admin_client.delete(f"/api/v1/hosts/{host.id}/shares/bad name")
    assert r.status_code == 404
    docker.containers = []
    r = await admin_client.delete(f"/api/v1/hosts/{host.id}/shares/media")
    assert r.status_code == 204, r.text
    assert "media" not in docker.volumes and "pgdata" in docker.volumes
    assert not any(re.match(r"docker volume rm .*pgdata", c) for c in docker.commands)


async def test_host_page_has_the_card_and_dialog(admin_client, docker):
    host = await _seed()
    page = (await admin_client.get(f"/hosts/{host.id}")).text
    assert 'data-render="host_shares"' in page and 'id="add-share"' in page
    assert "the address tower reaches it from" in page

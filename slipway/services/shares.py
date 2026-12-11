"""Network shares on a host: NFS exports and SMB shares that its containers mount, as Docker volumes.

A share is a named Docker volume of the ``local`` driver whose options make Docker mount the share itself:
``type=nfs`` (device ``:/export``) or ``type=cifs`` (device ``//server/share``), with ``o`` holding the server's
address, the protocol version, ``ro``/``rw`` and, for SMB, the login. Containers use it by name, like any volume
(``-v media:/media``, or ``external: true`` in a compose file). Docker mounts it when a container that uses it
starts and unmounts it when the last one stops, so there is nothing in ``/etc/fstab``, no root needed (the SSH
user is in the ``docker`` group) and it survives a restart, also on Unraid, whose ``/etc`` lives in RAM.

The host is the record: Slipway lists the volumes it finds there (``LIST_COMMAND``), its own marked with the
``slipway.share`` label and any made by hand, and keeps nothing in its database. An SMB password is sent on stdin,
never on a command line Slipway logs, and every password Docker echoes back (``docker volume inspect``, a failed
mount's message) is masked before it leaves this module. Docker itself keeps it in the volume's options, which
anyone in the host's ``docker`` group can read.

Adding a share tests it first: Slipway creates the volume and mounts it in a throwaway container
(``TEST_IMAGE``, the deployer's cleanup image); a share that doesn't mount is removed again and the reason given
in plain words. Removing a share removes only the volume, never the files on the server, and only a volume
that is an NFS or SMB share.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

from slipway.services.data import human_bytes

LABEL = "slipway.share"
TEST_IMAGE = "alpine:3.20"
# Pulling the test image the first time, and an NFS server that doesn't answer, both take a while.
TEST_TIMEOUT = 240
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SERVER_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9-]{1,63})*\.?|\[?[0-9A-Fa-f:.]+\]?)$")
_ACCOUNT_RE = re.compile(r"^[^\s,=\\/:*?\"<>|]{1,104}$")  # a Windows/Samba user or domain, without the separators
_EXTRA_RE = re.compile(r"^[A-Za-z0-9_.=:/-]+$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

NFS_VERSIONS = ("4.2", "4.1", "4", "3")
SMB_VERSIONS = ("auto", "3.1.1", "3.0", "2.1", "2.0", "1.0")
# Docker's mount type for each kind, and the types a volume made by hand may carry.
DOCKER_TYPE = {"nfs": "nfs", "smb": "cifs"}
KIND_OF_TYPE = {"nfs": "nfs", "nfs4": "nfs", "cifs": "smb", "smb3": "smb"}
# Set from the form's own fields: an extra option may not set them a second time.
_OWNED_KEYS = frozenset({"addr", "ro", "rw", "vers", "nfsvers", "username", "user", "password", "pass", "domain",
                         "dom", "workgroup", "guest", "credentials", "cred", "uid", "gid"})

_SEP = "--slipway-shares--"
# The local volumes with their options, then one line per container: name, state, instance label, compose
# project and the volumes and folders it mounts.
LIST_COMMAND = (
    "ids=$(docker volume ls -q --filter driver=local) && "
    "if [ -n \"$ids\" ]; then docker volume inspect $ids; else echo '[]'; fi; "
    f"echo '{_SEP}'; "
    "docker ps -a --no-trunc --format "
    "'{{.Names}}\\t{{.State}}\\t{{.Label \"slipway.instance\"}}\\t{{.Label \"com.docker.compose.project\"}}\\t{{.Mounts}}'"
)


class ShareError(ValueError):
    """A share Slipway can't make as asked, or one that didn't mount: the message is for the person."""


@dataclass(frozen=True)
class ShareSpec:
    """What the Add share form asks for, checked."""

    name: str
    kind: str  # nfs | smb
    server: str
    path: str  # NFS: the export, "/srv/media"; SMB: the share and any folder in it, "media/movies"
    version: str
    read_only: bool = False
    username: str = ""
    password: str = field(default="", repr=False)
    domain: str = ""
    uid: int | None = None
    gid: int | None = None
    extra: tuple[str, ...] = ()

    @property
    def device(self) -> str:
        return f":{self.path}" if self.kind == "nfs" else f"//{self.server}/{self.path}"

    @property
    def source(self) -> str:
        """The share as people write it: ``nas:/srv/media`` or ``//nas/media``."""
        return f"{self.server}:{self.path}" if self.kind == "nfs" else self.device

    def options(self) -> str:
        """Docker's ``o`` option: what the kernel is given when it mounts the share. Holds the SMB password."""
        server = self.server.strip("[]")
        opts = [f"addr={server}"]
        if self.kind == "nfs":
            opts.append(f"nfsvers={self.version}")
        else:
            if self.username:
                opts.append(f"username={self.username}")
                # The kernel reads a doubled comma in a password as one comma.
                opts.append("password=" + self.password.replace(",", ",,"))
                if self.domain:
                    opts.append(f"domain={self.domain}")
            else:
                opts.append("guest")
            if self.version != "auto":
                opts.append(f"vers={self.version}")
        opts.append("ro" if self.read_only else "rw")
        if self.uid is not None:
            opts.append(f"uid={self.uid}")
        if self.gid is not None:
            opts.append(f"gid={self.gid}")
        opts.extend(self.extra)
        return ",".join(opts)


# ---------------------------------------------------------------------- reading what people type


def parse_source(kind: str, text: str) -> tuple[str, str]:
    """(server, path) from a share's address as people paste it.

    NFS: ``nas:/srv/media`` or ``nfs://nas/srv/media``. SMB: ``//nas/media``, ``\\\\nas\\media`` (Windows) or
    ``smb://nas/media``, with any folder inside the share after it.
    """
    text = (text or "").strip()
    if not text or _CONTROL_RE.search(text):
        raise ShareError("Enter the share's address")
    if kind == "nfs":
        if text.lower().startswith("nfs://"):
            server, slash, path = text[6:].partition("/")
            path = slash + path
        elif text.startswith("["):  # [fd00::10]:/srv/media
            inner, bracket, path = text[1:].partition("]:")
            server = f"[{inner}]"
            if not bracket:
                raise ShareError("Write an NFS export as server:/path, such as [fd00::10]:/srv/media")
        else:
            server, colon, path = text.partition(":")
            if not colon:
                raise ShareError("Write an NFS export as server:/path, such as nas.local:/mnt/user/media")
        path = path.strip()
        if not path.startswith("/"):
            raise ShareError("Name the export after the server, starting with /, such as nas.local:/mnt/user/media")
        return _server(server), re.sub(r"/{2,}", "/", path).rstrip("/") or "/"
    text = text.replace("\\", "/")
    for scheme in ("smb://", "cifs://"):
        if text.lower().startswith(scheme):
            text = text[len(scheme):]
    server, _, path = text.strip("/").partition("/")
    path = re.sub(r"/{2,}", "/", path.strip("/"))
    if not path:
        raise ShareError("Name the share after the server, such as //nas.local/media")
    return _server(server), path


def _server(value: str) -> str:
    value = value.strip()
    if not value or not _SERVER_RE.match(value):
        raise ShareError(f"{value or 'The server'} isn't a host name or IP address")
    return value


def default_name(kind: str, server: str, path: str) -> str:
    """A volume name for a share nobody named: the last part of its path, ``media`` for ``//nas/media``."""
    last = [p for p in path.split("/") if p][-1:] or [server.split(".")[0]]
    name = re.sub(r"[^A-Za-z0-9_.-]+", "-", last[0]).strip("-._").lower()
    return (name or kind)[:64]


def build(body: dict[str, Any]) -> ShareSpec:
    """A checked ``ShareSpec`` from the Add share form (the API's ``ShareIn``, as a dict)."""
    kind = str(body.get("kind") or "")
    if kind not in DOCKER_TYPE:
        raise ShareError("Pick NFS or SMB")
    server, path = parse_source(kind, str(body.get("source") or ""))
    name = str(body.get("name") or "").strip() or default_name(kind, server, path)
    if not NAME_RE.match(name):
        raise ShareError("A volume name is letters, digits, dots, dashes and underscores, starting with a letter "
                         "or digit, up to 64 characters")
    versions = NFS_VERSIONS if kind == "nfs" else SMB_VERSIONS
    version = str(body.get("version") or ("4" if kind == "nfs" else "auto"))
    if version not in versions:
        raise ShareError(f"{'NFS' if kind == 'nfs' else 'SMB'} version must be one of {', '.join(versions)}")
    username = domain = password = ""
    if kind == "smb":
        username = str(body.get("username") or "").strip()
        domain = str(body.get("domain") or "").strip()
        if "\\" in username and not domain:  # HOME\jim, as Windows writes a domain account
            domain, username = (part.strip() for part in username.split("\\", 1))
        password = str(body.get("password") or "")
        for label, value in (("user name", username), ("domain", domain)):
            if value and not _ACCOUNT_RE.match(value):
                raise ShareError(f"That {label} has a character SMB doesn't allow there")
        if domain and not username:
            raise ShareError("A domain goes with a user name: enter both, or neither for guest access")
        if _CONTROL_RE.search(password):
            raise ShareError("The password can't hold a line break or other control character")
        if username and not password:
            raise ShareError(f"Enter {username}'s password, or clear the user name for guest access")
    ids: dict[str, int | None] = {}
    for key in ("uid", "gid"):
        value = body.get(key)
        if value in (None, "") or kind == "nfs":  # NFS has no such option: the server says who owns what
            ids[key] = None
            continue
        try:
            ids[key] = int(value)
        except (TypeError, ValueError):
            raise ShareError(f"The owner's {key} is a number, such as 1000") from None
        if not 0 <= ids[key] < 2**32 - 1:
            raise ShareError(f"The owner's {key} is out of range")
    extra = tuple(o for o in (s.strip() for s in str(body.get("extra_options") or "").split(",")) if o)
    for opt in extra:
        if not _EXTRA_RE.match(opt):
            raise ShareError(f"{opt!r} isn't a mount option Slipway passes on (letters, digits and . _ = : / -)")
        if opt.split("=", 1)[0].lower() in _OWNED_KEYS:
            raise ShareError(f"Set {opt.split('=', 1)[0]} with its own field, not as an extra option")
    return ShareSpec(name=name, kind=kind, server=server, path=path, version=version,
                     read_only=bool(body.get("read_only")), username=username, password=password, domain=domain,
                     uid=ids["uid"], gid=ids["gid"], extra=extra)


# ---------------------------------------------------------------------- commands


def create_command(spec: ShareSpec) -> str:
    """Make the volume. ``o`` comes on stdin (send ``spec.options()``) so the password is in no command line
    Slipway keeps."""
    q = shlex.quote
    return (f"docker volume create --driver local --label {q(LABEL + '=' + spec.kind)} "
            f"--opt type={DOCKER_TYPE[spec.kind]} "
            f"--opt {q('device=' + spec.device)} --opt \"o=$(cat)\" {q(spec.name)}")


def exists_command(name: str) -> str:
    return f"docker volume inspect {shlex.quote(name)} >/dev/null 2>&1 && echo taken || echo free"


def test_command(name: str) -> str:
    """Mount the volume, read-only, in a throwaway container: its size and how many entries are at the top."""
    return (f"docker run --rm --network none --label {LABEL}.test=1 -v {shlex.quote(name + ':/share:ro')} "
            f"--entrypoint sh {TEST_IMAGE} -c "
            + shlex.quote("df -kP /share | tail -n 1; echo \"entries $(ls -A /share | wc -l)\""))


def remove_command(name: str) -> str:
    return f"docker volume rm {shlex.quote(name)}"


# ---------------------------------------------------------------------- reading what Docker says

# A password runs to the next single comma, to ": " (where Docker's error message goes on) or to the line's end.
_PASSWORD_RE = re.compile(r"(?im)\b(pass(?:word)?=)(?:,,|[^,\n])*?(?=,(?!,)|: |$)")


def mask(text: str, *secrets: str) -> str:
    """``text`` with every ``password=`` value, and each of ``secrets`` written out, replaced by dots."""
    text = _PASSWORD_RE.sub(r"\1•••", text)
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        text = text.replace(secret, "•••").replace(secret.replace(",", ",,"), "•••")
    return text


@dataclass(frozen=True)
class Container:
    """A container on the host and the volumes it mounts (as ``docker ps`` names them)."""

    name: str
    state: str
    label: str  # its slipway.instance label
    project: str  # its compose project
    mounts: tuple[str, ...]


def _option_value(options: str, key: str) -> str:
    for part in re.split(r"(?<!,),(?!,)", options):
        k, _, v = part.partition("=")
        if k.strip().lower() == key:
            return v
    return ""


def _flags(options: str) -> set[str]:
    return {p.strip().lower() for p in re.split(r"(?<!,),(?!,)", options) if "=" not in p}


def describe(volume: dict[str, Any]) -> dict[str, Any] | None:
    """A share as the host page shows it, from one ``docker volume inspect`` entry; None for any other volume."""
    opts = volume.get("Options") or {}
    kind = KIND_OF_TYPE.get(str(opts.get("type") or "").lower())
    if kind is None:
        return None
    o = str(opts.get("o") or "")
    device = str(opts.get("device") or "")
    server = _option_value(o, "addr")
    if kind == "nfs":
        host_part, _, path = device.partition(":")
        source = f"{host_part or server}:{path}" if path else device
        version = _option_value(o, "nfsvers") or _option_value(o, "vers") or ("4" if opts.get("type") == "nfs4" else "")
        username = ""
    else:
        source = device.replace("\\", "/")
        version = _option_value(o, "vers") or "auto"
        username = _option_value(o, "username") or _option_value(o, "user")
        server = server or source.strip("/").split("/")[0]
    labels = volume.get("Labels") or {}
    return {
        "name": str(volume.get("Name") or ""),
        "kind": kind,
        "server": server,
        "source": source,
        "version": version,
        "read_only": "ro" in _flags(o),
        "username": username,
        "options": mask(o),
        "managed": LABEL in labels,
        "created_at": volume.get("CreatedAt"),
    }


def parse_list(output: str) -> tuple[list[dict[str, Any]], list[Container]]:
    """Read ``LIST_COMMAND``'s output: (the shares, sorted by name; every container with what it mounts)."""
    volumes_text, sep, containers_text = output.partition(_SEP)
    if not sep:
        raise ShareError(_docker_problem(output) or "Docker's list of volumes came back incomplete")
    start = volumes_text.find("[")
    try:
        volumes = json.loads(volumes_text[start:]) if start >= 0 else None
    except ValueError:
        volumes = None
    if not isinstance(volumes, list):
        raise ShareError(_docker_problem(volumes_text) or "Docker's list of volumes wasn't JSON")
    shares = sorted((s for s in (describe(v) for v in volumes if isinstance(v, dict)) if s),
                    key=lambda s: s["name"])
    containers = []
    for line in containers_text.splitlines():
        parts = line.split("\t")
        if len(parts) != 5:
            continue
        name, state, label, project, mounts = parts
        containers.append(Container(name=name, state=state, label=label, project=project,
                                    mounts=tuple(m.strip() for m in mounts.split(",") if m.strip())))
    return shares, containers


def _docker_problem(output: str) -> str:
    text = mask(output.strip())
    if "permission denied" in text.lower() and "docker" in text.lower():
        return "The SSH user can't use Docker: add it to the docker group"
    if "command not found" in text or "not found" in text.split("\n")[0]:
        return "Docker isn't installed on the host"
    return ""


@dataclass(frozen=True)
class TestResult:
    size: int | None  # bytes
    used: int | None
    free: int | None
    entries: int | None

    def as_dict(self) -> dict[str, Any]:
        return {"size": self.size, "used": self.used, "free": self.free, "entries": self.entries}

    def summary(self, name: str) -> str:
        """``media mounted: 1.2 TiB free of 3.6 TiB, 14 items at the top``."""
        bits = []
        if self.size is not None and self.free is not None:
            bits.append(f"{human_bytes(self.free)} free of {human_bytes(self.size)}")
        if self.entries is not None:
            bits.append(f"{self.entries} item{'' if self.entries == 1 else 's'} at the top")
        return f"{name} mounted" + (": " + ", ".join(bits) if bits else "")


def parse_test(output: str) -> TestResult:
    """Read ``test_command``'s output: ``df -kP``'s line for the share and the count of its entries."""
    size = used = free = entries = None
    for line in output.splitlines():
        parts = line.split()
        if parts[:1] == ["entries"] and len(parts) == 2 and parts[1].isdigit():
            entries = int(parts[1])
        elif len(parts) >= 6 and parts[-1] == "/share" and all(p.isdigit() for p in parts[1:4]):
            size, used, free = (int(p) * 1024 for p in parts[1:4])
    return TestResult(size, used, free, entries)


# What the kernel's errno means for a share that didn't mount, by kind.
_REASONS: tuple[tuple[str, str, str], ...] = (
    ("permission denied",
     "The server refused this host: check that the export allows {client}, and its squash settings",
     "The server refused the login: check the user name and password, and that the user may open the share"),
    ("access denied", "The server refused this host: check that the export allows {client}",
     "The server refused the login: check the user name and password, and that the user may open the share"),
    ("no such file or directory", "The server has no export at that path",
     "The server has no share by that name (or no such folder in it)"),
    ("connection refused", "The server isn't serving NFS (nothing answered on its NFS port)",
     "The server isn't serving SMB (nothing answered on port 445)"),
    ("no route to host", "The host can't reach the server", "The host can't reach the server"),
    ("host is down", "The host can't reach the server", "The host can't reach the server"),
    ("network is unreachable", "The host can't reach the server", "The host can't reach the server"),
    ("timed out", "The server didn't answer in time: check the address and that the host can reach it",
     "The server didn't answer in time: check the address and that the host can reach it"),
    ("no such host", "The host can't resolve the server's name: use its IP address",
     "The host can't resolve the server's name: use its IP address"),
    ("protocol not supported", "The server doesn't speak that NFS version: pick another",
     "The server doesn't speak that SMB version: pick another, or Auto"),
    ("no such device", "The host's kernel has no NFS client: install nfs-common",
     "The host's kernel has no SMB (CIFS) client: install cifs-utils, or linux-modules-extra on Ubuntu"),
    ("operation not supported", "The server doesn't support that NFS version or an option: pick another version",
     "The server rejected an option: try another SMB version"),
    ("invalid argument", "The kernel rejected the mount options: check the version and the extra options",
     "The kernel rejected the mount options: check the version and the extra options, or try Auto"),
)


def explain_failure(kind: str, output: str, *, client: str = "this host", secrets: tuple[str, ...] = ()) -> str:
    """Why a share didn't mount, in plain words, followed by what Docker said (passwords masked)."""
    said = mask(output.strip(), *secrets)
    lines = [ln for ln in said.splitlines() if ln.strip()]
    detail = next((ln for ln in reversed(lines) if "mount" in ln.lower() or "error" in ln.lower()),
                  lines[-1] if lines else "")
    lowered = detail.lower()
    reason = ""
    for needle, nfs_reason, smb_reason in _REASONS:
        if needle in lowered:
            reason = (nfs_reason if kind == "nfs" else smb_reason).format(client=client)
            break
    detail = detail[-600:]
    if not reason:
        return f"The share didn't mount: {detail}" if detail else "The share didn't mount"
    return f"{reason}. Docker said: {detail}"


def usage_snippet(name: str, target: str = "/data") -> str:
    """The compose lines that mount the share in a service (``external``: Slipway made it, compose doesn't)."""
    return (f"services:\n  app:\n    volumes:\n      - {name}:{target}\n"
            f"volumes:\n  {name}:\n    external: true\n")

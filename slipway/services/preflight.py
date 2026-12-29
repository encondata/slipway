"""Preflight: what a deploy of an instance will meet, found before anything is deployed.

Changes nothing anywhere. For the instance as it is about to be saved (``Draft``) it

* reads its source on the branch: the compose file (and the ``.env`` next to it), the Dockerfile or
  slipway.yml from GitHub, or the image's digest from its registry;
* compose: fills in every ``${VAR}`` the compose file uses the way Compose will on the host (the
  instance's variables over the repository's ``.env``, then the file's own defaults), and reports each
  variable that is required and missing, left empty, or set and never used;
* lists the host ports in use on the host, as the deploy's ports step does, and plans the instance's
  host ports with the same rules (``ports.plan``): which port each published container port lands on,
  and which would move or stop the deploy;
* resolves each hostname to the service and port it reaches (``switchyard.resolve_route``), so a
  hostname named before the first deploy is known to work, and on which host port.

Each finding is a ``Check``: ``error`` (the deploy would fail, or a hostname would not be published),
``warning`` (it would run, perhaps not as meant) or ``ok``.
"""

from __future__ import annotations

import posixpath
import re
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from slipway.models import BuildSource, Host, Instance, Repository
from slipway.services import deployer, environments, manifest, ports, registry, ssh, switchyard
from slipway.services.discovery import parse_dotenv
from slipway.services.github import GitHubClient, GitHubError

open_session = ssh.open_session  # replaced in tests
resolve_image = registry.resolve  # replaced in tests

ERROR, WARNING, OK = "error", "warning", "ok"
# A value that is a relative folder (``./library``): inside the release directory, which every deploy replaces.
RELATIVE_PATH_RE = re.compile(r"^\.{1,2}(/|$)")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_BRACED_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])(.*))?$", re.S)
MAX_ENV_FILES = 10  # env_file entries checked against the repository


@dataclass
class Draft:
    """The instance a preflight checks: a saved one with its pending changes, or one not created yet."""

    host: Host
    name: str
    slug: str
    build_source: str
    repository: Repository | None = None
    branch: str | None = None
    image: str | None = None
    compose_file: str = "docker-compose.yml"
    compose_text: str | None = None  # the compose file as edited in Slipway; None or "": the repository's
    compose_base: str | None = None  # the digest of the repository's file it was edited from
    dockerfile_path: str = "Dockerfile"
    manifest_file: str = manifest.DEFAULT_FILE
    env: dict[str, str] = field(default_factory=dict)
    app_settings: dict[str, str] = field(default_factory=dict)
    app_services: list[str] | None = None
    ports: list[dict[str, Any]] = field(default_factory=list)
    port_overrides: list[dict[str, Any]] = field(default_factory=list)
    auto_ports: bool = True
    routes: list[dict[str, Any]] = field(default_factory=list)
    instance_id: uuid.UUID | None = None  # None until it is created
    compose_project: str = ""
    own_names: frozenset[str] = frozenset()  # a claimed container its first deploy replaces

    @classmethod
    def of(cls, instance: Instance, **changes: Any) -> Draft:
        """``instance`` with ``changes`` (the fields of an update), without touching the instance itself."""
        values: dict[str, Any] = dict(
            host=instance.host, name=instance.name, slug=instance.slug, build_source=str(instance.build_source),
            repository=instance.repository, branch=instance.branch, image=instance.image,
            compose_file=instance.compose_file or "docker-compose.yml",
            compose_text=instance.compose_text, compose_base=instance.compose_base,
            dockerfile_path=instance.dockerfile_path or "Dockerfile",
            manifest_file=instance.manifest_file or manifest.DEFAULT_FILE,
            env=dict(instance.env or {}), app_settings=dict(instance.app_settings or {}),
            app_services=instance.app_services, ports=[dict(p) for p in instance.ports or []],
            port_overrides=[dict(o) for o in instance.port_overrides or []], auto_ports=instance.auto_ports,
            routes=[dict(r) for r in instance.routes or []], instance_id=instance.id,
            compose_project=instance.compose_project,
            own_names=frozenset({instance.running_container_name} if instance.claimed_container else ()),
        )
        values.update({k: v for k, v in changes.items() if v is not None})
        return cls(**values)

    @property
    def by_service(self) -> bool:
        return self.build_source in (BuildSource.COMPOSE, BuildSource.APP)


@dataclass
class Check:
    level: str
    area: str  # source, variables, ports, hostnames
    text: str


@dataclass
class Result:
    checks: list[Check] = field(default_factory=list)
    variables: list[dict[str, Any]] = field(default_factory=list)
    ports: list[dict[str, Any]] = field(default_factory=list)
    ports_checked: bool = False  # the host's ports in use were read
    routes: list[dict[str, Any]] = field(default_factory=list)
    services: list[str] = field(default_factory=list)  # compose or app services, for naming them in a hostname

    def add(self, level: str, area: str, text: str) -> None:
        self.checks.append(Check(level, area, text))

    @property
    def ok(self) -> bool:
        return not any(c.level == ERROR for c in self.checks)

    def to_json(self) -> dict[str, Any]:
        order = {ERROR: 0, WARNING: 1, OK: 2}
        checks = sorted(self.checks, key=lambda c: order.get(c.level, 3))
        return {
            "ok": self.ok,
            "errors": sum(c.level == ERROR for c in self.checks),
            "warnings": sum(c.level == WARNING for c in self.checks),
            "checks": [{"level": c.level, "area": c.area, "text": c.text} for c in checks],
            "variables": self.variables, "ports": self.ports, "ports_checked": self.ports_checked,
            "routes": self.routes, "services": self.services,
        }


# ------------------------------------------------------------------ compose variables


@dataclass
class VarUse:
    """How the compose file uses one variable."""

    name: str
    services: set[str] = field(default_factory=set)
    plain: bool = False  # ``${VAR}`` or ``$VAR``: empty when unset
    default: str | None = None  # from ``${VAR:-default}`` or ``${VAR-default}``
    required: str | None = None  # the message of ``${VAR:?message}`` or ``${VAR?message}``
    required_nonempty: bool = False  # ``:?``: an empty value fails too


class Interpolator:
    """Compose's ``${...}`` interpolation over a parsed compose file, recording each variable it meets.

    Follows the compose specification: ``$$`` is a ``$``; ``${VAR:-d}``/``${VAR-d}`` default when unset or
    empty / unset; ``${VAR:?m}``/``${VAR?m}`` fail; ``${VAR:+r}``/``${VAR+r}`` replace when set. Defaults
    are filled in only when used, as Compose does.
    """

    def __init__(self, values: dict[str, str]) -> None:
        self.values = values
        self.uses: dict[str, VarUse] = {}
        self.failures: list[str] = []
        self.service: str | None = None

    def _use(self, name: str) -> VarUse:
        use = self.uses.setdefault(name, VarUse(name))
        if self.service:
            use.services.add(self.service)
        return use

    def _resolve(self, name: str, op: str, arg: str) -> str:
        value = self.values.get(name)
        use = self._use(name)
        if op in (":-", "-"):
            use.default = use.default if use.default is not None else arg
            unset = not value if op == ":-" else value is None
            return self.text(arg) if unset else str(value)
        if op in (":?", "?"):
            use.required = arg or use.required or ""
            use.required_nonempty = use.required_nonempty or op == ":?"
            if (not value) if op == ":?" else value is None:
                self.failures.append(name)
            return value or ""
        if op in (":+", "+"):
            return self.text(arg) if ((value) if op == ":+" else value is not None) else ""
        use.plain = True
        return value or ""

    def text(self, s: str) -> str:
        out: list[str] = []
        i, n = 0, len(s)
        while i < n:
            c = s[i]
            if c != "$":
                out.append(c)
                i += 1
                continue
            nxt = s[i + 1] if i + 1 < n else ""
            if nxt == "$":
                out.append("$")
                i += 2
            elif nxt == "{":
                depth, j = 0, i + 1
                while j < n:
                    if s[j] == "{":
                        depth += 1
                    elif s[j] == "}":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                if j >= n:  # unterminated: Compose refuses it; keep it as written
                    out.append(s[i:])
                    break
                m = _BRACED_RE.match(s[i + 2 : j])
                if m is None:
                    out.append(s[i : j + 1])
                else:
                    out.append(self._resolve(m.group(1), m.group(2) or "", m.group(3) or ""))
                i = j + 1
            else:
                m = _NAME_RE.match(s, i + 1)
                if m is None:
                    out.append("$")
                    i += 1
                else:
                    out.append(self._resolve(m.group(0), "", ""))
                    i = m.end()
        return "".join(out)

    def walk(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.walk(v) for v in value]
        if isinstance(value, dict):
            return {k: self.walk(v) for k, v in value.items()}
        return value

    def compose(self, data: dict[str, Any]) -> dict[str, Any]:
        """The compose file with its variables filled in; each variable records the services that use it."""
        out: dict[str, Any] = {}
        for key, value in data.items():
            if key == "services" and isinstance(value, dict):
                services = {}
                for name, svc in value.items():
                    self.service = str(name)
                    services[name] = self.walk(svc)
                self.service = None
                out[key] = services
            else:
                out[key] = self.walk(value)
        return out


def _active_services(config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The services ``docker compose up`` starts: those without ``profiles``."""
    services = config.get("services") if isinstance(config.get("services"), dict) else {}
    return {str(k): v for k, v in services.items() if isinstance(v, dict) and not v.get("profiles")}


def _port_entries(svc: dict[str, Any]) -> list[Any]:
    value = svc.get("ports")
    return value if isinstance(value, list) else []


def _parse_short_port(spec: str) -> tuple[str, str, str, str] | None:
    """``[ip:][host:]container[/protocol]`` -> (ip, host, container, protocol); None when it does not parse."""
    spec, _, proto = spec.strip().partition("/")
    ip = ""
    if spec.startswith("["):
        end = spec.find("]")
        if end < 0 or spec[end + 1 : end + 2] != ":":
            return None
        ip, spec = spec[1:end], spec[end + 2 :]
    parts = spec.split(":")
    if len(parts) == 1:
        return ip, "", parts[0], proto or "tcp"
    if len(parts) == 2:
        return ip, parts[0], parts[1], proto or "tcp"
    if len(parts) == 3 and not ip:
        return parts[0], parts[1], parts[2], proto or "tcp"
    return None


_PORT_RE = re.compile(r"^\d{1,5}(?:-\d{1,5})?$")


def compose_ports(config: dict[str, Any], raw: dict[str, Any]) -> tuple[list[ports.Binding], list[str]]:
    """The host ports an interpolated compose file publishes, as ``docker compose config`` would give them to
    ``ports.compose_bindings``, and the entries that would make Compose fail. Ports without a host port or
    with a range are left out, as there."""
    variables = ports._raw_variables(raw)  # noqa: SLF001 - the same reading the deploy uses
    out: list[ports.Binding] = []
    bad: list[str] = []
    for name, svc in sorted(_active_services(config).items()):
        for entry in _port_entries(svc):
            if isinstance(entry, dict):
                ip, host = str(entry.get("host_ip") or ""), str(entry.get("published") or "")
                container, proto = str(entry.get("target") or ""), str(entry.get("protocol") or "tcp")
            elif isinstance(entry, str | int):
                parsed = _parse_short_port(str(entry))
                if parsed is None:
                    bad.append(f"{name}: {entry!r}")
                    continue
                ip, host, container, proto = parsed
            else:
                bad.append(f"{name}: {entry!r}")
                continue
            if not _PORT_RE.match(container) or (host and not _PORT_RE.match(host)) or proto not in ("tcp", "udp", "sctp"):
                bad.append(f"{name}: {entry!r}")
                continue
            if not host or "-" in host or "-" in container or proto not in ports.PROTOCOLS:
                continue  # Docker picks the host port, or a range
            port, target = int(host), int(container)
            if not (1 <= port <= 65535 and 1 <= target <= 65535):
                bad.append(f"{name}: {entry!r}")
                continue
            out.append(ports.Binding(name, target, proto, port, ip, variables.get((name, target, proto))))
    return out, bad


def _env_files(svc: dict[str, Any]) -> list[tuple[str, bool]]:
    """(path, required) of a service's ``env_file`` entries."""
    value = svc.get("env_file")
    items = value if isinstance(value, list) else [value] if value else []
    out = []
    for item in items:
        if isinstance(item, str):
            out.append((item, True))
        elif isinstance(item, dict) and isinstance(item.get("path"), str):
            out.append((item["path"], item.get("required", True) is not False))
    return out


def _reads_dotenv(services: dict[str, dict[str, Any]]) -> bool:
    """Whether a service passes the project's ``.env`` (where Slipway writes the variables) to its container."""
    return any(posixpath.normpath(p) == ".env" for svc in services.values() for p, _ in _env_files(svc))


# --------------------------------------------------------------------------- the run


async def run(db: AsyncSession, draft: Draft, *, token: str | None) -> Result:
    """Check ``draft`` as its next deploy would meet it. Never raises for what it finds."""
    result = Result()
    declared: list[ports.Binding] | None = None
    exposed: dict[str, list[int]] = {}
    app_ports: list[dict[str, Any]] | None = None
    source = draft.build_source
    if source == BuildSource.COMPOSE:
        declared, exposed = await _compose(draft, result, token)
    elif source == BuildSource.APP:
        app_ports = await _app(draft, result, token)
    elif source == BuildSource.IMAGE:
        await _image(draft, result)
        declared = ports.dockerfile_bindings(draft.ports)
    else:
        await _dockerfile(draft, result, token)
        declared = ports.dockerfile_bindings(draft.ports)
    published: list[dict[str, Any]] = []
    if declared is not None:
        published = await _plan(db, draft, declared, result)
    elif app_ports is not None:
        published = app_ports
    await _routes(db, draft, published, exposed, result, readable=declared is not None or app_ports is not None)
    return result


def _gh_text(draft: Draft, exc: GitHubError, path: str) -> str:
    repo = draft.repository.full_name if draft.repository else "the repository"
    return f"Could not read {path} on {draft.branch} of {repo} from GitHub: {exc}"


async def _compose(draft: Draft, result: Result, token: str | None) -> tuple[list[ports.Binding] | None, dict[str, list[int]]]:
    repo, branch, path = draft.repository, draft.branch, draft.compose_file
    if repo is None or not branch:
        result.add(ERROR, "source", "Choose the repository and branch to deploy")
        return None, {}
    folder = posixpath.dirname(path)
    try:
        async with GitHubClient(token) as gh:
            theirs = await gh.get_file(repo.github_id, path, branch)
            text = draft.compose_text or theirs
            if text is None:
                result.add(ERROR, "source", f"{repo.full_name} has no {path} on branch {branch}")
                return None, {}
            if theirs is None:
                await gh.get_commit(repo.github_id, branch)  # the file may be Slipway's alone, but not the branch
            try:
                names = set(await gh.list_dir(repo.github_id, folder, branch))
            except GitHubError:
                names = set()
            repo_env_text = await gh.get_file(repo.github_id, posixpath.join(folder, ".env"), branch) if ".env" in names else None
            raw = ports.load_compose_yaml(text)
            if raw is None or not isinstance(raw.get("services"), dict) or not raw["services"]:
                problem = ports.compose_yaml_problem(text)
                result.add(ERROR, "source", f"{path} is not a compose file with services " + (
                    f"(its YAML does not parse: {problem})" if problem else
                    "(its YAML does not parse, or it has no services:)"))
                return None, {}
            missing_files = await _missing_env_files(gh, draft, raw, names)
    except GitHubError as exc:
        result.add(ERROR, "source", _gh_text(draft, exc, path))
        return None, {}
    if draft.compose_text:
        result.add(OK, "source", f"Read {path} as edited in Slipway")
        if theirs is not None and draft.compose_base and deployer.compose_digest(theirs) != draft.compose_base:
            result.add(WARNING, "source", f"{path} on {branch} has changed since it was edited in Slipway: the deploy "
                                          "uses the edited one. Show the compose file on the instance's form to compare")
    else:
        result.add(OK, "source", f"Read {path} on {branch}")
    if raw.get("include") or any(isinstance(s, dict) and s.get("extends") for s in raw["services"].values()):
        result.add(WARNING, "source", f"{path} uses include or extends: only the services written in it are checked")
    repo_env: dict[str, str] = parse_dotenv(repo_env_text)[0] if repo_env_text is not None else {}
    values = {**repo_env, **draft.env}  # Slipway's values are written after the repository's .env
    interp = Interpolator(values)
    config = interp.compose(raw)
    active = _active_services(config)
    result.services = sorted(active)
    _variables(draft, result, interp, repo_env, active)
    for svc_file in missing_files:
        result.add(ERROR, "source", svc_file)
    declared, bad = compose_ports(config, raw)
    for entry in bad:
        result.add(ERROR, "ports", f"Compose can't read the port {entry} once its variables are filled in")
    exposed = {}
    for name, svc in active.items():
        found = []
        expose = svc.get("expose")
        for e in expose if isinstance(expose, list) else []:
            m = re.match(r"^(\d{1,5})", str(e))
            if m:
                found.append(int(m.group(1)))
        if found:
            exposed[name] = found
    return declared, exposed


async def _missing_env_files(gh: GitHubClient, draft: Draft, raw: dict[str, Any], names: set[str]) -> list[str]:
    """The services' required ``env_file`` entries the repository doesn't have (Compose stops on them). The
    project's ``.env`` is always there: Slipway writes it."""
    repo, folder = draft.repository, posixpath.dirname(draft.compose_file)
    assert repo is not None
    wanted: dict[str, list[str]] = {}
    for name, svc in _active_services(raw).items():
        for path, required in _env_files(svc):
            if not required or "$" in path or path.startswith("/"):
                continue
            rel = posixpath.normpath(posixpath.join(folder, path))
            if rel == posixpath.normpath(posixpath.join(folder, ".env")) or rel.startswith(".."):
                continue
            wanted.setdefault(rel, []).append(name)
    out: list[str] = []
    listings: dict[str, set[str]] = {posixpath.normpath(folder) if folder else ".": names}
    for rel, services in list(wanted.items())[:MAX_ENV_FILES]:
        where = posixpath.dirname(rel) or "."
        if where not in listings:
            try:
                listings[where] = set(await gh.list_dir(repo.github_id, "" if where == "." else where, draft.branch))
            except GitHubError:
                listings[where] = set()
        if posixpath.basename(rel) not in listings[where]:
            out.append(f"{', '.join(sorted(set(services)))} reads env_file {rel}, which is not in the repository: "
                       "Compose stops on a missing env file (add the file, or mark it required: false)")
    return out


def _variables(draft: Draft, result: Result, interp: Interpolator, repo_env: dict[str, str],
               services: dict[str, dict[str, Any]]) -> None:
    for name in sorted(interp.uses):
        use = interp.uses[name]
        where = f" ({', '.join(sorted(use.services))})" if use.services else ""
        if name in draft.env:
            source = "instance"
        elif name in repo_env:
            source = "repository"
        elif use.default is not None:
            source = "default"
        else:
            source = "unset"
        value = {**repo_env, **draft.env}.get(name)
        row: dict[str, Any] = {"name": name, "source": source, "services": sorted(use.services),
                               "required": use.required is not None, "empty": not value}
        if use.default is not None:
            row["default"] = use.default
        result.variables.append(row)
        if name in interp.failures:
            message = f": {use.required}" if use.required else ""
            state = "is empty" if value is not None else "is not set"
            result.add(ERROR, "variables", f"{name}{where} {state}, and the compose file requires it{message}")
        elif use.plain and value is None and use.default is None:
            result.add(WARNING, "variables", f"{name}{where} is not set: Compose fills in an empty value")
        elif use.plain and value == "" and source == "instance":
            result.add(WARNING, "variables", f"{name}{where} is empty")
        if value and RELATIVE_PATH_RE.match(value):
            result.add(WARNING, "variables", f"{name} is a relative folder ({value}): it is inside the release, "
                                             "which every deploy replaces, so data put there is lost")
    unused = sorted(k for k in draft.env if k not in interp.uses)
    if unused and not _reads_dotenv(services):
        result.add(WARNING, "variables",
                   f"The compose file does not use {', '.join(unused)}: Compose only fills in ${{...}} with them, and "
                   "no service reads .env with env_file, so the containers won't see them")
    missing = sum(1 for c in result.checks if c.area == "variables" and c.level == ERROR)
    if interp.uses and not missing:
        result.add(OK, "variables", f"All {len(interp.uses)} variable(s) the compose file uses have a value or a default")


async def _dockerfile(draft: Draft, result: Result, token: str | None) -> None:
    repo, branch = draft.repository, draft.branch
    if repo is None or not branch:
        result.add(ERROR, "source", "Choose the repository and branch to deploy")
        return
    try:
        async with GitHubClient(token) as gh:
            text = await gh.get_file(repo.github_id, draft.dockerfile_path, branch)
    except GitHubError as exc:
        result.add(ERROR, "source", _gh_text(draft, exc, draft.dockerfile_path))
        return
    if text is None:
        result.add(ERROR, "source", f"{repo.full_name} has no {draft.dockerfile_path} on branch {branch}")
    else:
        result.add(OK, "source", f"Read {draft.dockerfile_path} on {branch}")


async def _image(draft: Draft, result: Result) -> None:
    if not draft.image:
        result.add(ERROR, "source", "Name the container image to run")
        return
    try:
        ref = registry.parse(draft.image)
        digest = await resolve_image(ref)
    except (registry.RegistryError, ValueError) as exc:
        result.add(ERROR, "source", f"Could not find the image {draft.image}: {exc}")
        return
    result.add(OK, "source", f"{ref.label} is {digest[:19]}")


async def _app(draft: Draft, result: Result, token: str | None) -> list[dict[str, Any]] | None:
    """slipway.yml: its settings must have values; its services' ports are what hostnames reach. Host ports are
    chosen by the deploy (the app's ports step)."""
    repo, branch, path = draft.repository, draft.branch, draft.manifest_file
    if repo is None or not branch:
        result.add(ERROR, "source", "Choose the repository and branch to deploy")
        return None
    try:
        async with GitHubClient(token) as gh:
            text = await gh.get_file(repo.github_id, path, branch)
    except GitHubError as exc:
        result.add(ERROR, "source", _gh_text(draft, exc, path))
        return None
    if text is None:
        result.add(ERROR, "source", f"{repo.full_name} has no {path} on branch {branch}")
        return None
    try:
        man = manifest.parse(text)
    except manifest.ManifestError as exc:
        result.add(ERROR, "source", f"{path}: {exc}")
        return None
    result.add(OK, "source", f"Read {path} on {branch}")
    for s in man.settings:
        value = draft.app_settings.get(s.key, s.default)
        result.variables.append({"name": s.key, "source": "instance" if s.key in draft.app_settings else
                                 "default" if s.default else "unset", "services": [], "required": s.required,
                                 "empty": not value})
        if s.required and not value:
            result.add(ERROR, "variables", f"{s.label or s.key} ({s.key}) is required by {path}")
    on = man.services_on(draft.app_services)
    result.services = sorted(s.name for s in on)
    result.add(OK, "ports", f"Host ports for {path}'s services are chosen when it deploys")
    return [{"service": s.name, "container": s.port, "host": None, "protocol": s.protocol} for s in on if s.port]


async def _scan(draft: Draft) -> tuple[ports.HostPorts, str | None]:
    """The host's ports in use, or (nothing, why they could not be read)."""
    host = draft.host
    try:
        target = ssh.SSHTarget.from_host(host)
    except ssh.HostNotBuilt as exc:
        return ports.HostPorts(), str(exc)
    if not host.is_pinned:
        return ports.HostPorts(), f"{host.name} has not passed a connection check yet"
    try:
        async with open_session(target) as remote:
            _, output = await remote.run(ports.SCAN_COMMAND, check=False, timeout=60)
    except ssh.SSHError as exc:
        return ports.HostPorts(), f"Could not connect to {host.name}: {exc}"
    return ports.parse_scan(
        output, instance_id=str(draft.instance_id or uuid.uuid4()), compose_project=draft.compose_project,
        own_names=draft.own_names,
    ), None


async def _plan(db: AsyncSession, draft: Draft, declared: list[ports.Binding], result: Result) -> list[dict[str, Any]]:
    """Plan the host ports as the deploy will; the rows hostnames are resolved against."""
    if not declared:
        return []
    host_ports, problem = await _scan(draft)
    result.ports_checked = problem is None
    if problem:
        result.add(WARNING, "ports", f"Only other Slipway instances' ports were checked, not every port in use on "
                                     f"{draft.host.name}. {problem.rstrip('.')}.")
    for port, protocol, name in await deployer.reserved_ports(draft.host.id, draft.instance_id):
        host_ports.reserve(port, protocol, f"Slipway instance {name}")
    overrides = ports.override_map(draft.port_overrides, declared) if draft.by_service else {}
    try:
        plan = ports.plan(declared, host_ports, overrides=overrides, auto=draft.auto_ports, host_name=draft.host.name)
    except ports.PortError as exc:
        result.add(ERROR, "ports", str(exc))
        for b in declared:
            result.ports.append({"service": b.service, "container": b.container, "protocol": b.protocol,
                                 "declared": b.host, "host": b.host, "taken_by": host_ports.user(b.host, b.protocol)})
        # Hostnames still resolve to the declared ports, so their own problems show too.
        return [{"service": b.service, "container": b.container, "protocol": b.protocol, "host": b.host}
                for b in declared]
    moved = {given: why for _, given, why in plan.moved}
    for d, b in zip(plan.declared, plan.bindings, strict=True):
        row = {"service": b.service, "container": b.container, "protocol": b.protocol, "declared": d.host,
               "host": b.host}
        if b in moved:
            row["moved"] = moved[b]
            result.add(WARNING, "ports", f"Host port {d.describe()} is {moved[b]}: it will use {b.host} instead")
        result.ports.append(row)
    if not plan.moved:
        result.add(OK, "ports", f"{len(plan.bindings)} host port(s) free on {draft.host.name}"
                   if result.ports_checked else f"{len(plan.bindings)} host port(s) planned")
    return ports.binding_rows(plan)


async def _routes(db: AsyncSession, draft: Draft, published: list[dict[str, Any]], exposed: dict[str, list[int]],
                  result: Result, *, readable: bool) -> None:
    if not draft.routes:
        return
    conflict = await hostname_conflict(db, [r["hostname"] for r in draft.routes], draft.instance_id)
    if conflict:
        result.add(ERROR, "hostnames", conflict)
    if await switchyard.load_config(db) is None:
        result.add(WARNING, "hostnames", "Switchyard is not set up: the hostnames are saved, and published once it is")
    for r in draft.routes:
        row: dict[str, Any] = {"hostname": r["hostname"], "service": r.get("service"), "container": r.get("container")}
        if not readable:
            row["problem"] = "the source could not be read (see above)"
            result.routes.append(row)
            continue
        match, problem = switchyard.resolve_route(r, published, by_service=draft.by_service)
        if match is None:
            svc = r.get("service")
            if svc and svc in exposed and not any(p.get("service") == svc for p in published):
                problem += (f" ({svc} only exposes {', '.join(map(str, exposed[svc]))} to other services: publish it "
                            "under ports: in the compose file)")
            elif svc and draft.by_service and result.services and svc not in result.services:
                problem = f"there is no service {svc} (the services are {', '.join(result.services)})"
            row["problem"] = problem
            result.add(ERROR, "hostnames", f"{r['hostname']}: {problem}")
        else:
            row.update(service=match.get("service"), container=int(match["container"]))
            if match.get("host") is not None:
                row["host_port"] = int(match["host"])
                row["upstream"] = f"{draft.host.upstream_address}:{int(match['host'])}"
                what = f"{match['service']} container port {match['container']}" if match.get("service") else (
                    f"container port {match['container']}")
                result.add(OK, "hostnames", f"{r['hostname']} → {row['upstream']} ({what})")
            else:
                result.add(OK, "hostnames", f"{r['hostname']} → {match['service']} container port {match['container']}")
        result.routes.append(row)


async def hostname_conflict(db: AsyncSession, hostnames: list[str], instance_id: uuid.UUID | None) -> str | None:
    """Why one of ``hostnames`` can't be this instance's: another instance or a live environment has it."""
    wanted = set(hostnames)
    if not wanted:
        return None
    stmt = select(Instance.name, Instance.routes)
    if instance_id is not None:
        stmt = stmt.where(Instance.id != instance_id)
    for name, other_routes in (await db.execute(stmt)).all():
        taken = wanted & {r.get("hostname") for r in other_routes or []}
        if taken:
            return f"{sorted(taken)[0]} is already a hostname of instance {name}"
    return await environments.environment_with_hostname(db, wanted)

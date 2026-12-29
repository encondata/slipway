"""Docker hosts reached over SSH.

A host an environment made (a droplet or a VM, ``owner_environment_id`` set) belongs to that environment:
``hosts.owned_host_refusal`` answers 409 for every change of how Slipway reaches it (its address, port, user,
credentials, deploy root, name), for DELETE and for reset-host-key, while its label and description stay
editable (phase 4 §3.3, phase 5 D18). A host a provider hasn't built yet has nothing to check: 409 with
``HostNotBuilt``'s text. ``HostOut.machine`` ({stage, account}) names the VM a Proxmox or ESXi host is (P5 §11).
"""

from __future__ import annotations

import uuid
from contextlib import AsyncExitStack
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm.attributes import flag_modified

from slipway.api.deps import DB, Auth, not_found, require
from slipway.core.permissions import Perm
from slipway.models import (
    BuildSource,
    Deployment,
    DeploymentStatus,
    Environment,
    Host,
    HostAuthMethod,
    HostOS,
    HostStatus,
    Instance,
    InstanceStatus,
    Machine,
    ProviderAccount,
)
from slipway.schemas import HostCreate, HostOut, HostSetupIn, HostSetupOut, HostUpdate, host_out
from slipway.services import audit, data, deployer, hosts, ports, provisioning, shares, ssh, tideline
from slipway.services.auth import AuthContext
from slipway.services.hosts import check_host

router = APIRouter(prefix="/hosts", tags=["hosts"])

Reader = Annotated[AuthContext, require(Perm.HOSTS_READ)]
Writer = Annotated[AuthContext, require(Perm.HOSTS_WRITE)]

open_session = ssh.open_session  # replaced in tests


def _apply_credentials(host: Host, body: HostCreate | HostUpdate) -> None:
    method = body.auth_method
    if method is None:
        # Update without changing method: allow replacing the key / password in place.
        if body.private_key and host.auth_method == HostAuthMethod.KEY:
            method = "key"
        elif body.password and host.auth_method == HostAuthMethod.PASSWORD:
            method = "password"
        else:
            return
    if method == "generate":
        host.private_key, host.public_key = ssh.generate_keypair(comment=f"slipway@{host.name}")
        host.key_passphrase = None
        host.password = None
        host.auth_method = HostAuthMethod.KEY
    elif method == "key":
        if not body.private_key:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Paste the private key Slipway should use")
        try:
            host.public_key = ssh.public_key_from_private(body.private_key, body.key_passphrase)
        except ssh.SSHError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        host.private_key = body.private_key.strip() + "\n"
        host.key_passphrase = body.key_passphrase or None
        host.password = None
        host.auth_method = HostAuthMethod.KEY
    elif method == "password":
        if not body.password:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "A password is required")
        host.password = body.password
        host.private_key = host.key_passphrase = host.public_key = None
        host.auth_method = HostAuthMethod.PASSWORD


async def _get(db: DB, host_id: uuid.UUID) -> Host:
    host = await db.get(Host, host_id)
    if host is None:
        raise not_found("Host")
    return host


async def owned_by_of(db: DB, found: list[Host]) -> dict[uuid.UUID, dict[str, Any]]:
    """``HostOut.owned_by`` ({id, name, slot}) of each host an environment made, in two queries."""
    owned = [h for h in found if h.owner_environment_id is not None]
    if not owned:
        return {}
    env_ids = {h.owner_environment_id for h in owned}
    names = dict((await db.execute(select(Environment.id, Environment.name).where(Environment.id.in_(env_ids)))).all())
    ids = [h.id for h in owned]
    slots = {host_id: slot for host_id, slot in (await db.execute(
        select(Machine.host_id, Machine.slot).where(Machine.host_id.in_(ids)))).all()}
    for host_id, env_id, slot in (await db.execute(
            select(Instance.host_id, Instance.environment_id, Instance.slot).where(Instance.host_id.in_(ids)))).all():
        if env_id is not None and slots.get(host_id) is None:
            slots[host_id] = slot
    return {h.id: {"id": h.owner_environment_id, "name": names.get(h.owner_environment_id), "slot": slots.get(h.id)}
            for h in owned}


async def machines_of(db: DB, found: list[Host]) -> dict[uuid.UUID, dict[str, Any]]:
    """``HostOut.machine`` ({stage, account: {id, name, provider}}) of each host that is a VM Slipway made."""
    ids = [h.id for h in found if h.owner_environment_id is not None]
    if not ids:
        return {}
    rows = (await db.execute(
        select(Machine.host_id, Machine.stage, ProviderAccount.id, ProviderAccount.name, ProviderAccount.provider)
        .join(ProviderAccount, ProviderAccount.id == Machine.account_id).where(Machine.host_id.in_(ids)))).all()
    return {host_id: {"stage": stage, "account": {"id": account_id, "name": name, "provider": provider}}
            for host_id, stage, account_id, name, provider in rows}


async def _out(db: DB, host: Host) -> HostOut:
    return host_out(host, owned_by=(await owned_by_of(db, [host])).get(host.id),
                    machine=(await machines_of(db, [host])).get(host.id))


async def _refuse_owned(db: DB, host: Host, action: str) -> None:
    """409 with ``hosts.owned_host_refusal``'s text when ``action`` isn't allowed on a host an environment made."""
    problem = await hosts.owned_host_problem(db, host, action=action)
    if problem:
        raise HTTPException(status.HTTP_409_CONFLICT, problem)


# PATCH fields that change how Slipway reaches a host. An owned host refuses each one that would change.
_REACH_FIELDS = ("name", "hostname", "port", "username", "proxy_address", "lan_address", "deploy_root")
_CREDENTIAL_FIELDS = ("auth_method", "private_key", "key_passphrase", "password")


def _changed_fields(host: Host, body: HostUpdate) -> set[str]:
    """The reach and credential fields a PATCH would change (a field sent with its current value doesn't)."""
    changed = {f for f in _CREDENTIAL_FIELDS if getattr(body, f) is not None}
    for field in _REACH_FIELDS:
        value = getattr(body, field)
        if value is None:
            continue
        current = getattr(host, field)
        if field in ("proxy_address", "lan_address"):
            value, current = value or None, current or None
        if value != current:
            changed.add(field)
    return changed


def _forget_host_key(host: Host) -> None:
    """Clear the pinned key and health status, so the host must be verified again.

    The columns are always written, even when this session loaded them as already empty: a check that
    pinned a key after they were loaded must not keep that key.
    """
    host.host_key = host.host_key_fingerprint = None
    host.status = HostStatus.UNKNOWN
    host.last_error = None
    for column in ("host_key", "host_key_fingerprint", "status", "last_error"):
        flag_modified(host, column)


async def _stored_fingerprint(db: DB, host: Host) -> str | None:
    """The pinned key's fingerprint as stored now, read with a row lock, before ``_forget_host_key``.

    A check may have pinned a key since ``host`` was loaded, and that is the key being cleared. On PostgreSQL
    the lock also makes this wait for a check that is writing its result, or a later check wait for this
    request (its compare-and-set then no longer matches and the result is discarded).
    """
    return await db.scalar(select(Host.host_key_fingerprint).where(Host.id == host.id).with_for_update())


@router.get("")
async def list_hosts(ctx: Reader, db: DB) -> list[HostOut]:
    found = list((await db.scalars(select(Host).order_by(Host.name))).all())
    owned = await owned_by_of(db, found)
    vms = await machines_of(db, found)
    return [host_out(h, owned_by=owned.get(h.id), machine=vms.get(h.id)) for h in found]


def _not_while_setting_up(host: Host) -> None:
    if host.setup_running or provisioning.runner.running(host.id):
        raise HTTPException(status.HTTP_409_CONFLICT, f"Slipway is setting up {host.name}; try again when it finishes")


def _admin_login(os_type: str, username: str | None, password: str | None, ssh_user: str) -> provisioning.AdminLogin:
    if not password:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Enter the admin password Slipway should use once to set up the server")
    if os_type == HostOS.UNRAID:
        if ssh_user != "root" or username not in (None, "root"):
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "Unraid lets only root sign in over SSH: use root as the SSH user, with root's password"
            )
        return provisioning.AdminLogin("root", password)
    if ssh_user == "root":
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "Pick a separate SSH user for Slipway to create, such as deploy, rather than root"
        )
    return provisioning.AdminLogin(username or "root", password)


def _start_setup(host: Host, admin: provisioning.AdminLogin, ctx: AuthContext) -> None:
    try:
        provisioning.runner.start(host.id, admin, ctx.user.id)
    except provisioning.SetupError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc


@router.post("", status_code=201)
async def create_host(body: HostCreate, ctx: Writer, request: Request, db: DB) -> HostOut:
    """Add a host. With ``setup: "new"`` Slipway also sets the server up, in the background, with the
    one-time admin login (follow it with GET /hosts/{id}/setup)."""
    if await db.scalar(select(Host).where(Host.name == body.name)):
        raise HTTPException(status.HTTP_409_CONFLICT, "A host with this name already exists")
    admin = (
        _admin_login(body.os_type, body.admin_username, body.admin_password, body.username)
        if body.setup == "new" else None
    )
    if admin is not None:
        body = body.model_copy(update={"auth_method": "generate"})  # Slipway installs its own key
    host = Host(
        name=body.name,
        hostname=body.hostname,
        port=body.port,
        username=body.username,
        label=body.label or "",
        description=body.description or "",
        deploy_root=body.deploy_root or hosts.default_deploy_root(body.os_type),
        proxy_address=body.proxy_address or None,
        lan_address=body.lan_address or None,
        os_type=body.os_type,
        metrics={},
        created_by_id=ctx.user.id,
    )
    _apply_credentials(host, body)
    if admin is not None:
        provisioning.begin(host)
    db.add(host)
    await db.flush()
    audit.record(db, "host.create", actor=ctx.user, target=host, summary=f"Added host {host.name} ({host.address})", request=request)
    if admin is not None:
        audit.record(
            db, "host.setup_started", actor=ctx.user, target=host, request=request,
            summary=f"Started setting up {host.name} as {admin.username}: {provisioning.work_on(host)}",
        )
    await db.commit()
    if admin is not None:
        _start_setup(host, admin, ctx)
    return host_out(host)


@router.get("/{host_id}/setup")
async def get_setup(host_id: uuid.UUID, ctx: Reader, db: DB) -> HostSetupOut:
    host = await _get(db, host_id)
    return HostSetupOut(status=host.setup_status, step=host.setup_step, error=host.setup_error, log=host.setup_log or "")


@router.post("/{host_id}/setup", status_code=202)
async def start_setup(host_id: uuid.UUID, body: HostSetupIn, ctx: Writer, request: Request, db: DB) -> HostOut:
    """Set the host up (again) with a one-time admin login: user, Slipway's key, Docker and the deploy root."""
    host = await _get(db, host_id)
    _not_while_setting_up(host)
    if (host.provider or "ssh") != "ssh" or host.owner_environment_id is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, f"{host.name} was made by Slipway, which sets it up itself")
    if host.auth_method != HostAuthMethod.KEY or not host.public_key:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "Slipway can only set up a host it signs in to with a key: switch it to a generated key first"
        )
    if host.os_type not in (None, *provisioning.OS_LABELS):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Slipway can only set up Ubuntu and Unraid servers")
    admin = _admin_login(provisioning.os_of(host), body.admin_username, body.admin_password, host.username)
    provisioning.begin(host)
    audit.record(
        db, "host.setup_started", actor=ctx.user, target=host, request=request,
        summary=f"Started setting up {host.name} as {admin.username}: {provisioning.work_on(host)}",
    )
    await db.commit()
    _start_setup(host, admin, ctx)
    return host_out(host)


@router.get("/{host_id}")
async def get_host(host_id: uuid.UUID, ctx: Reader, db: DB) -> HostOut:
    return await _out(db, await _get(db, host_id))


async def _deployed_instances(db: DB, host: Host) -> list[Instance]:
    """Instances on the host that have ever been deployed (they have files under its deploy root)."""
    ever_deployed = or_(
        Instance.status != InstanceStatus.CREATED,
        Instance.current_commit_sha.is_not(None),
        Instance.last_deployed_at.is_not(None),
    )
    # Instances given a folder of their own don't live under the deploy root and stay where they are.
    stmt = select(Instance).where(Instance.host_id == host.id, ever_deployed, Instance.deploy_dir.is_(None))
    return list(await db.scalars(stmt.order_by(Instance.name)))


async def _deploying(db: DB, instances: list[Instance]) -> bool:
    if any(inst.status == InstanceStatus.DEPLOYING for inst in instances):
        return True
    active = select(func.count()).select_from(Deployment).where(
        Deployment.instance_id.in_([inst.id for inst in instances]),
        Deployment.status.in_([DeploymentStatus.QUEUED, DeploymentStatus.RUNNING]),
    )
    return bool(await db.scalar(active))


@router.patch("/{host_id}")
async def update_host(host_id: uuid.UUID, body: HostUpdate, ctx: Writer, request: Request, db: DB) -> HostOut:
    """Update the host. A new deploy root moves the files of instances deployed on it over SSH.

    Answers the host, with a ``warning`` when the move left something for the user to do.
    """
    host = await _get(db, host_id)
    _not_while_setting_up(host)
    old_root = host.deploy_root
    to_move: list[Instance] = []
    if body.deploy_root is not None and body.deploy_root != old_root:
        to_move = await _deployed_instances(db, host)
    if host.owner_environment_id is not None:
        # A host an environment made: only its label and description change here (phase 4 §3.3, P5 D18).
        changed = _changed_fields(host, body)
        if "deploy_root" in changed and to_move:
            await _refuse_owned(db, host, "move_root")
        for field in sorted(changed):
            await _refuse_owned(db, host, "address" if field == "name" else field)
    if body.name and body.name != host.name:
        if await db.scalar(select(Host).where(Host.name == body.name)):
            raise HTTPException(status.HTTP_409_CONFLICT, "A host with this name already exists")
    if to_move:
        reconnects = (
            (body.hostname and body.hostname != host.hostname)
            or (body.port and body.port != host.port)
            or (body.username and body.username != host.username)
            or body.auth_method
            or body.private_key
            or body.password
        )
        if reconnects:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "Change the deploy root on its own: Slipway moves the instances' files over the current connection. "
                "Save the address or sign-in change separately.",
            )

    async def save() -> None:
        if body.name and body.name != host.name:
            host.name = body.name
        moved = (body.hostname and body.hostname != host.hostname) or (body.port and body.port != host.port)
        old_address = host.address
        old_fingerprint = await _stored_fingerprint(db, host) if moved else None
        for field in ("hostname", "port", "username", "label", "description", "deploy_root"):
            value = getattr(body, field)
            if value is not None:
                setattr(host, field, value)
        if body.proxy_address is not None:
            host.proxy_address = body.proxy_address or None
        if body.lan_address is not None:
            host.lan_address = body.lan_address or None
        _apply_credentials(host, body)
        summary = f"Updated host {host.name}"
        if moved:  # possibly a different machine: forget the pinned host key and re-verify
            _forget_host_key(host)
            summary += f" (address {old_address} -> {host.address})"
        if to_move:
            summary += f" (moved {', '.join(i.name for i in to_move)} from {old_root} to {host.deploy_root})"
        audit.record(db, "host.update", actor=ctx.user, target=host, summary=summary, request=request)
        if moved and old_fingerprint:
            audit.record(
                db, "host.key_reset", actor=ctx.user, target=host, request=request,
                summary=f"Cleared pinned key {old_fingerprint} for {host.name}: address changed to {host.address}",
            )
        await db.commit()

    if not to_move:
        await save()
        return await _out(db, host)

    notes: list[str] = []
    try:
        async with AsyncExitStack() as stack:
            # Every runner key of the instances on the host: members of one environment share theirs (§8.2).
            keys = {k for inst in to_move for k in data.runner_keys(inst)}
            await stack.enter_async_context(deployer.runner.exclusive(tuple(keys)))
            if await _deploying(db, to_move):
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "A deployment is in progress on this host; change the deploy root when it finishes",
                )
            await db.commit()  # release the DB connection during SSH
            notes = await deployer.move_deploy_root(host, to_move, body.deploy_root, save=save)
    except deployer.RunnerBusy as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except deployer.DeployError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except ssh.SSHError as exc:
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY, f"Could not move the files on {host.name}: {exc}. Nothing was changed."
        ) from exc
    if notes:
        audit.record(
            db, "host.deploy_root_notes", actor=ctx.user, target=host, request=request,
            summary=f"Moving {host.name}'s deploy root to {host.deploy_root}: {' '.join(notes)}",
            details={"warning": " ".join(notes)},
        )
        await db.commit()
        return JSONResponse({**(await _out(db, host)).model_dump(mode="json"), "warning": " ".join(notes)})
    return await _out(db, host)


@router.delete("/{host_id}", status_code=204)
async def delete_host(host_id: uuid.UUID, ctx: Writer, request: Request, db: DB) -> None:
    host = await _get(db, host_id)
    _not_while_setting_up(host)
    await _refuse_owned(db, host, "delete")
    in_use = await db.scalar(select(func.count()).select_from(Instance).where(Instance.host_id == host.id))
    if in_use:
        raise HTTPException(status.HTTP_409_CONFLICT, f"{in_use} instance(s) still run on this host; remove them first")
    audit.record(db, "host.delete", actor=ctx.user, target=host, summary=f"Removed host {host.name}", request=request)
    await db.delete(host)
    await db.commit()


@router.post("/{host_id}/check")
async def check(host_id: uuid.UUID, ctx: Auth, request: Request, db: DB) -> HostOut:
    """Probe the host. The first successful check pins its SSH host key, which needs hosts:write. A host a
    provider makes pins its own key and is checked with hosts:read once built; before that, 409."""
    host = await _get(db, host_id)
    _not_while_setting_up(host)
    owned = (host.provider or "ssh") != "ssh"
    needed = Perm.HOSTS_READ if host.is_pinned or owned else Perm.HOSTS_WRITE
    if not ctx.can(needed):
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"Missing permission: {needed}")
    await _refuse_owned(db, host, "check")
    try:
        checked = await check_host(db, host, actor=ctx.user, request=request)
    except ssh.HostNotBuilt as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    if checked is None:
        raise not_found("Host")
    return await _out(db, checked)


class LogAgentIn(BaseModel):
    enabled: bool
    # Install again even when nothing changed (a new ingest key, the files written again).
    reinstall: bool = False


@router.put("/{host_id}/log-agent", status_code=202)
async def set_log_agent(host_id: uuid.UUID, body: LogAgentIn, ctx: Writer, request: Request, db: DB) -> HostOut:
    """Send the host's logs to Tideline, or stop. Slipway installs (or removes) Tideline's agent in the
    background; the host's ``log_agent.status`` follows it. A host an environment made (a droplet, a VM) may send
    its logs too, once it is built."""
    host = await _get(db, host_id)
    _not_while_setting_up(host)
    await _refuse_owned(db, host, "check")
    state = dict(host.log_agent or {})
    if body.enabled:
        if await tideline.load_config(db) is None:
            raise HTTPException(status.HTTP_409_CONFLICT, "Set up Tideline under Settings → Integrations first")
        if not host.is_pinned:
            raise HTTPException(status.HTTP_409_CONFLICT, f"Verify the connection to {host.name} first")
        was_on = bool(state.get("enabled"))
        host.log_agent = {**state, "enabled": True, "status": tideline.INSTALLING, "error": None}
        summary = (f"Reinstalled Tideline's log agent on {host.name}" if was_on
                   else f"Turned on sending {host.name}'s logs to Tideline")
        job = tideline.sync(host.id, force=body.reinstall or not was_on)
    else:
        if not state:
            return await _out(db, host)
        host.log_agent = {**state, "enabled": False, "status": tideline.REMOVING, "error": None}
        summary = f"Turned off sending {host.name}'s logs to Tideline: removing the agent"
        job = tideline.remove(host.id)
    flag_modified(host, "log_agent")
    audit.record(db, "host.log_agent", actor=ctx.user, target=host, summary=summary, request=request,
                 details={"enabled": body.enabled, "source": tideline.source_name(host)})
    await db.commit()
    tideline.in_background(job)
    return await _out(db, host)


@router.post("/{host_id}/reset-host-key")
async def reset_host_key(host_id: uuid.UUID, ctx: Writer, request: Request, db: DB) -> HostOut:
    host = await _get(db, host_id)
    _not_while_setting_up(host)
    await _refuse_owned(db, host, "reset_key")
    old = await _stored_fingerprint(db, host)
    _forget_host_key(host)
    audit.record(db, "host.key_reset", actor=ctx.user, target=host, summary=f"Reset pinned key {old} for {host.name}", request=request)
    await db.commit()
    return await _out(db, host)


# ------------------------------------------------------------------ ports in use


def _recorded_ports(inst: Instance) -> list[dict[str, Any]]:
    """The host ports Slipway holds for the instance: as configured (Dockerfile, image) or as last published."""
    if inst.status == InstanceStatus.CREATED:
        return []
    rows = inst.ports if inst.build_source in (BuildSource.DOCKERFILE, BuildSource.IMAGE) else inst.published_ports
    out = []
    for p in rows or []:
        try:
            host = int(p["host"])
            container = int(p["container"]) if p.get("container") is not None else None
            declared = int(p["declared"]) if p.get("declared") is not None else None
        except (KeyError, TypeError, ValueError):
            continue
        out.append({"port": host, "protocol": "udp" if p.get("protocol") == "udp" else "tcp",
                    "service": p.get("service"), "container_port": container, "declared": declared})
    return out


def _owner_of(pub: ports.Published | shares.Container, instances: list[Instance]) -> Instance | None:
    """The instance a container belongs to: by its label, its compose project, or its claimed name."""
    for inst in instances:
        if pub.label and pub.label == str(inst.id):
            return inst
    for inst in instances:
        if pub.project and pub.project in {inst.compose_project, *deployer.app_known_projects(inst)}:
            return inst
        if inst.claimed_container and pub.name == inst.running_container_name:
            return inst
    return None


def _port_rows(
    instances: list[Instance], sockets: set[tuple[int, str]] | None, published: list[ports.Published],
) -> list[dict[str, Any]]:
    """One row per port in use (or kept for an instance), with what uses it. ``sockets`` None: not scanned."""
    rows: dict[tuple[int, str, str], dict[str, Any]] = {}

    def row(port: int, protocol: str, owner: str, **fields: Any) -> dict[str, Any]:
        base = {"port": port, "port_end": None, "protocol": protocol, "live": False, "kind": "process",
                "instance": None, "service": None, "container_port": None, "declared": None,
                "container": None, "project": None}
        return rows.setdefault((port, protocol, owner), {**base, **fields})

    by_id = {str(i.id): i for i in instances}
    for pub in published:
        inst = _owner_of(pub, instances)
        owner = f"instance:{inst.id}" if inst else f"container:{pub.name}"
        r = row(pub.first, pub.protocol, owner, kind="instance" if inst else "container",
                instance=str(inst.id) if inst else None, container=pub.name, project=pub.project or None,
                container_port=pub.container)
        r["live"] = True
        if pub.last != pub.first:
            r["port_end"] = pub.last
    for inst in instances:
        for rec in _recorded_ports(inst):
            r = row(rec["port"], rec["protocol"], f"instance:{inst.id}", kind="instance", instance=str(inst.id))
            for key in ("service", "container_port", "declared"):
                if rec[key] is not None and r[key] is None:
                    r[key] = rec[key]
            if sockets and (rec["port"], rec["protocol"]) in sockets:
                r["live"] = True  # e.g. a container on the host network: no published port, but the socket is open
    covered = {(p, r["protocol"]) for r in rows.values() if r["live"]
               for p in range(r["port"], (r["port_end"] or r["port"]) + 1)}
    for port, protocol in sorted(sockets or ()):
        if (port, protocol) not in covered:
            row(port, protocol, "process")["live"] = True
    out = sorted(rows.values(), key=lambda r: (r["port"], r["protocol"], r["kind"] != "instance", r["container"] or ""))
    for r in out:
        r["instance"] = by_id.get(r["instance"]) if r["instance"] else None
    return out


def _port_view(r: dict[str, Any], ctx: AuthContext) -> dict[str, Any]:
    """A row as the API returns it. Without instances:read, which instance or container is left out; without
    environments:read, which environment."""
    inst: Instance | None = r.pop("instance")
    see_instances, see_envs = ctx.can(Perm.INSTANCES_READ), ctx.can(Perm.ENVIRONMENTS_READ)
    r["instance"] = {"id": str(inst.id), "name": inst.name, "status": str(inst.status)} \
        if inst is not None and see_instances else None
    r["environment"] = None
    env = inst.environment if inst is not None else None
    if env is not None and see_envs:
        r["environment"] = {"id": str(env.id), "name": env.name, "slot": str(inst.slot) if inst.slot else None,
                            "active": env.active_slot_id == inst.id, "deleted": env.is_deleted}
    if not see_instances:
        r["container"] = r["project"] = None
        r["service"] = None
    return r


@router.get("/{host_id}/ports")
async def list_ports(host_id: uuid.UUID, ctx: Reader, db: DB) -> dict[str, Any]:
    """The host ports in use on the host, read live over SSH, and the ones Slipway keeps for its instances.

    Each row says what holds the port: a Slipway instance (and the environment it is a slot of), another
    container, or a process on the host. When the host can't be read, the rows Slipway recorded come back
    with ``live`` false and ``warning`` says why.
    """
    host = await _get(db, host_id)
    instances = list((await db.scalars(select(Instance).where(Instance.host_id == host.id).order_by(Instance.name))).all())
    warning: str | None = None
    sockets: set[tuple[int, str]] | None = None
    published: list[ports.Published] = []
    if not ssh.host_is_built(host):
        warning = "The host isn't built yet"
    elif not host.is_pinned:
        warning = "Verify the connection to read the ports in use on the host"
    else:
        await db.commit()  # release the DB connection during SSH
        try:
            async with open_session(ssh.SSHTarget.from_host(host)) as remote:
                _, output = await remote.run(ports.SCAN_COMMAND, check=False, timeout=60)
            sockets, published = ports.scan_usage(output)
        except ssh.HostNotBuilt:
            warning = "The host isn't built yet"
        except ssh.SSHError as exc:
            warning = f"Could not read the host: {exc}"
    if warning:
        warning += ". Showing the ports Slipway keeps for its instances."
    rows = [_port_view(r, ctx) for r in _port_rows(instances, sockets, published)]
    return {"live": sockets is not None, "warning": warning, "ports": rows}


# ------------------------------------------------------------------ network shares
# NFS and SMB shares the host's containers mount, as Docker volumes (services/shares.py). Read live from the host;
# Slipway keeps no record of them.


class ShareIn(BaseModel):
    kind: str
    source: str = Field(max_length=500)  # nas:/srv/media, //nas/media, \\nas\media, smb://nas/media
    name: str = Field("", max_length=64)  # the volume's name; from the share's path when empty
    version: str = ""
    read_only: bool = False
    username: str = Field("", max_length=104)
    password: str = Field("", max_length=256, repr=False)
    domain: str = Field("", max_length=104)
    uid: int | None = None
    gid: int | None = None
    extra_options: str = Field("", max_length=300)


async def _share_target(db: DB, host: Host) -> ssh.SSHTarget:
    """Where to read or change the host's shares; 409 when Slipway can't sign in to it yet. Releases the DB
    connection for the SSH work that follows."""
    if not ssh.host_is_built(host):
        raise HTTPException(status.HTTP_409_CONFLICT, f"{host.name} isn't built yet")
    if not host.is_pinned:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Verify the connection to {host.name} first")
    target = ssh.SSHTarget.from_host(host)
    await db.commit()
    return target


def _ssh_failed(host: Host, exc: ssh.SSHError, *secrets: str) -> HTTPException:
    said = shares.mask(str(exc), *secrets)
    if isinstance(exc, ssh.CommandFailed):
        return HTTPException(status.HTTP_502_BAD_GATEWAY, f"Docker on {host.name} refused: {said}")
    return HTTPException(status.HTTP_502_BAD_GATEWAY, f"Could not reach {host.name}: {said}")


async def _list_shares(remote: ssh.RemoteSession) -> tuple[list[dict[str, Any]], list[shares.Container]]:
    _, output = await remote.run(shares.LIST_COMMAND, check=False, timeout=60)
    return shares.parse_list(output)


def _share_view(share: dict[str, Any], containers: list[shares.Container], instances: list[Instance],
                ctx: AuthContext) -> dict[str, Any]:
    """A share as the API returns it, with the containers that mount it. Without instances:read, which
    containers (and instances) is left out: only how many."""
    users = [c for c in containers if share["name"] in c.mounts]
    see = ctx.can(Perm.INSTANCES_READ)
    used_by = []
    for c in users:
        inst = _owner_of(c, instances) if see else None
        used_by.append({"container": c.name if see else None, "state": c.state,
                        "instance": {"id": str(inst.id), "name": inst.name} if inst is not None else None})
    return {**share, "used_by": used_by, "in_use": len(users), "snippet": shares.usage_snippet(share["name"])}


async def _find_share(remote: ssh.RemoteSession, host: Host, name: str) -> tuple[dict[str, Any], list[str]]:
    """The share ``name`` on the host and the containers that mount it; 404 for any other volume."""
    found, containers = await _list_shares(remote)
    share = next((s for s in found if s["name"] == name), None)
    if share is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{host.name} has no NFS or SMB share named {name}")
    return share, [c.name for c in containers if name in c.mounts]


@router.get("/{host_id}/shares")
async def list_shares(host_id: uuid.UUID, ctx: Reader, db: DB) -> dict[str, Any]:
    """The NFS and SMB shares on the host, read live: every local Docker volume that mounts one, Slipway's
    (``managed``) and ones made by hand, with the containers that use each. Passwords are masked."""
    host = await _get(db, host_id)
    instances = list((await db.scalars(select(Instance).where(Instance.host_id == host.id))).all())
    client = host.client_address
    if not ssh.host_is_built(host):
        return {"live": False, "warning": "The host isn't built yet", "shares": [], "client": client}
    if not host.is_pinned:
        return {"live": False, "warning": "Verify the connection to list the shares on the host", "shares": [],
                "client": client}
    target = await _share_target(db, host)
    try:
        async with open_session(target) as remote:
            found, containers = await _list_shares(remote)
    except shares.ShareError as exc:
        return {"live": False, "warning": str(exc), "shares": [], "client": client}
    except ssh.SSHError as exc:
        return {"live": False, "warning": f"Could not read the host: {shares.mask(str(exc))}", "shares": [],
                "client": client}
    return {"live": True, "warning": None, "client": client,
            "shares": [_share_view(s, containers, instances, ctx) for s in found]}


@router.post("/{host_id}/shares", status_code=201)
async def add_share(host_id: uuid.UUID, body: ShareIn, ctx: Writer, request: Request, db: DB) -> dict[str, Any]:
    """Add an NFS or SMB share as a Docker volume, then mount it in a throwaway container to prove it works. A
    share that doesn't mount is removed again: 400 with the reason. The password goes over stdin and is kept by
    Docker on the host only."""
    host = await _get(db, host_id)
    _not_while_setting_up(host)
    await _refuse_owned(db, host, "check")
    try:
        spec = shares.build(body.model_dump())
    except shares.ShareError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    target = await _share_target(db, host)
    secret = (spec.password,)
    failure: str | None = None
    try:
        async with open_session(target) as remote:
            _, taken = await remote.run(shares.exists_command(spec.name), check=False, timeout=30)
            if taken.strip().endswith("taken"):
                raise HTTPException(status.HTTP_409_CONFLICT,
                                    f"{host.name} already has a volume named {spec.name}: pick another name")
            await remote.run(shares.create_command(spec), input=spec.options(), timeout=60)
            try:
                code, output = await remote.run(shares.test_command(spec.name), check=False,
                                                timeout=shares.TEST_TIMEOUT)
            except ssh.SSHError:
                code, output = -1, "timed out"
            if code != 0:
                failure = shares.explain_failure(spec.kind, output, client=host.client_address, secrets=secret)
                await remote.run(shares.remove_command(spec.name), check=False, timeout=60)
    except ssh.SSHError as exc:
        raise _ssh_failed(host, exc, *secret) from exc
    if failure:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"{failure}. Nothing was added.")
    result = shares.parse_test(output)
    audit.record(db, "host.share_add", actor=ctx.user, target=host, request=request,
                 summary=f"Added the {spec.kind.upper()} share {spec.source} to {host.name} as the volume {spec.name}",
                 details={"name": spec.name, "kind": spec.kind, "source": spec.source, "read_only": spec.read_only,
                          "username": spec.username or None})
    await db.commit()
    return {"name": spec.name, "kind": spec.kind, "source": spec.source, "test": result.as_dict(),
            "message": f"Added {result.summary(spec.name)}", "snippet": shares.usage_snippet(spec.name)}


def _share_name(name: str) -> str:
    if not shares.NAME_RE.match(name):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such share")
    return name


@router.post("/{host_id}/shares/{name}/test")
async def test_share(host_id: uuid.UUID, name: str, ctx: Writer, db: DB) -> dict[str, Any]:
    """Mount the share, read-only, in a throwaway container: its size and free space, or 400 with why not."""
    host = await _get(db, host_id)
    _not_while_setting_up(host)
    name = _share_name(name)
    target = await _share_target(db, host)
    try:
        async with open_session(target) as remote:
            share, _ = await _find_share(remote, host, name)
            try:
                code, output = await remote.run(shares.test_command(name), check=False, timeout=shares.TEST_TIMEOUT)
            except ssh.SSHError:
                code, output = -1, "timed out"
    except ssh.SSHError as exc:
        raise _ssh_failed(host, exc) from exc
    if code != 0:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            shares.explain_failure(share["kind"], output, client=host.client_address))
    result = shares.parse_test(output)
    return {"name": name, "test": result.as_dict(), "message": result.summary(name)}


@router.delete("/{host_id}/shares/{name}", status_code=204)
async def remove_share(host_id: uuid.UUID, name: str, ctx: Writer, request: Request, db: DB) -> None:
    """Remove a share's volume from the host. The files on the server stay. 409 while a container (running or
    stopped) uses it; a volume that isn't an NFS or SMB share is never removed here (404)."""
    host = await _get(db, host_id)
    _not_while_setting_up(host)
    await _refuse_owned(db, host, "check")
    name = _share_name(name)
    target = await _share_target(db, host)
    try:
        async with open_session(target) as remote:
            share, users = await _find_share(remote, host, name)
            if users:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    f"{name} is used by {', '.join(users)}. Remove those containers (a stopped one still holds it) "
                    "or change them to stop using it first",
                )
            code, output = await remote.run(shares.remove_command(name), check=False, timeout=60)
    except ssh.SSHError as exc:
        raise _ssh_failed(host, exc) from exc
    if code != 0:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Docker didn't remove {name}: {shares.mask(output.strip())}")
    audit.record(db, "host.share_remove", actor=ctx.user, target=host, request=request,
                 summary=f"Removed the share {share['source']} (volume {name}) from {host.name}; its files stay on the server",
                 details={"name": name, "kind": share["kind"], "source": share["source"]})
    await db.commit()

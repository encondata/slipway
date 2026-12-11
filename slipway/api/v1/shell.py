"""The instance page's Shell: a WebSocket to an interactive shell in one of the instance's containers.

See ``services/shell.py`` for the frames. Every refusal is sent as an error message before the socket closes, since
a browser can't read why a WebSocket handshake failed. Needs ``instances:read`` and ``instances:shell``; each
shell opened is in the audit log (``instance.shell``)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, WebSocket

from slipway.api.deps import same_origin, websocket_auth
from slipway.core.permissions import Perm
from slipway.db.session import get_sessionmaker
from slipway.models import Instance, InstanceStatus
from slipway.services import audit, data, deployer, self_move, ssh
from slipway.services import shell as shells

router = APIRouter(prefix="/instances", tags=["instances"])


@router.websocket("/{instance_id}/shell")
async def instance_shell(websocket: WebSocket, instance_id: uuid.UUID, container: str = "",
                         cols: int = shells.DEFAULT_COLS, rows: int = shells.DEFAULT_ROWS) -> None:
    if not same_origin(websocket):
        await websocket.close(code=shells.CLOSE_FORBIDDEN)  # another site's page: no handshake at all
        return
    await websocket.accept()
    frozen = self_move.frozen_refusal("POST", websocket.url.path)
    if frozen is not None:
        await shells.refuse(websocket, frozen, shells.CLOSE_UNAVAILABLE)
        return
    async with get_sessionmaker()() as db:
        ctx = await websocket_auth(db, websocket)
        if ctx is None:
            await shells.refuse(websocket, "Sign in again to open a shell", shells.CLOSE_UNAUTHENTICATED)
            return
        missing = [p for p in (Perm.INSTANCES_READ, Perm.INSTANCES_SHELL) if not ctx.can(p)]
        if missing:
            await shells.refuse(websocket, f"Missing permission: {', '.join(missing)}", shells.CLOSE_FORBIDDEN)
            return
        instance = await db.get(Instance, instance_id)
        if instance is None:
            await shells.refuse(websocket, "Instance not found", shells.CLOSE_NOT_FOUND)
            return
        if instance.host is None:
            await shells.refuse(websocket, data.hostless_text(instance), shells.CLOSE_REFUSED)
            return
        if not container:
            await shells.refuse(websocket, "Choose a container", shells.CLOSE_REFUSED)
            return
        if instance.status == InstanceStatus.CREATED:
            await shells.refuse(websocket, f"{instance.name} isn't deployed yet", shells.CLOSE_REFUSED)
            return
        try:
            target = ssh.SSHTarget.from_host(instance.host)
            listing = shells.list_command(instance)
        except ssh.HostNotBuilt as exc:
            await shells.refuse(websocket, str(exc), shells.CLOSE_REFUSED)
            return
        except (deployer.DeployError, ssh.SSHError) as exc:  # a claimed container id that isn't one
            await shells.refuse(websocket, str(exc), shells.CLOSE_REFUSED)
            return
        user, host_name, name = ctx.user, instance.host.name, instance.name
    size = shells.clamp_size(cols, rows)
    try:
        async with ssh.open_session(target) as remote:
            _, output = await remote.run(listing, check=False, timeout=60)
            running = shells.running_containers(output)
            if container not in running:
                await shells.refuse(
                    websocket,
                    f"{container} isn't one of {name}'s running containers"
                    + (f" ({', '.join(running)})" if running else ": none is running"),
                    shells.CLOSE_REFUSED,
                )
                return
            process = await remote.open_terminal(shells.exec_command(container), cols=size[0], rows=size[1])
            async with get_sessionmaker()() as db:
                audit.record(db, "instance.shell", actor=user, target=instance, request=websocket,  # type: ignore[arg-type]
                             summary=f"Opened a shell in {container} ({name} on {host_name})",
                             details={"container": container, "host": host_name})
                await db.commit()
            try:
                await shells.bridge(websocket, process)
            finally:
                process.close()
    except ssh.SSHError as exc:
        await shells.refuse(websocket, str(exc), shells.CLOSE_UNAVAILABLE)

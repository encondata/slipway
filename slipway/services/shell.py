"""A shell in one of an instance's containers, in the browser (the instance page's Shell).

The browser opens a WebSocket to ``/api/v1/instances/{id}/shell?container=<name>&cols=&rows=``. Slipway checks the
name is one of the instance's running containers, read with the same ``docker ps`` the Containers card shows, so
the shell never reaches another instance's container on the same host. It then opens a pseudo-terminal over SSH
and runs ``docker exec -it`` there, starting bash when the image has it, else sh.

Frames: the terminal's output goes to the browser as binary frames. The browser sends JSON text frames,
``{"type": "input", "data": "..."}`` and ``{"type": "resize", "cols": 120, "rows": 40}``. Slipway's own
messages are JSON text frames too: ``{"type": "error", "message": "..."}`` before the shell starts, and
``{"type": "exit", "status": 0}`` when it ends.
"""

from __future__ import annotations

import asyncio
import json
import shlex
from contextlib import suppress
from typing import Any

import asyncssh
from starlette.websockets import WebSocket, WebSocketDisconnect, WebSocketState

from slipway.services import deployer

# Inside the container, in its working directory: bash when the image has it, else sh (busybox and alpine images
# only have sh).
_PICK_SHELL = "if command -v bash >/dev/null 2>&1; then exec bash; fi; exec sh"
# The terminal's size the browser may ask for, and what it gets when it asks for nothing usable.
MIN_COLS, MAX_COLS, MIN_ROWS, MAX_ROWS = 10, 500, 2, 200
DEFAULT_COLS, DEFAULT_ROWS = 80, 24
# The shell is closed after this long without a keystroke or a resize from the browser.
IDLE_SECONDS = 30 * 60
# The most one input frame may carry (a large paste arrives in one frame).
MAX_INPUT_CHARS = 64 * 1024
OUTPUT_CHUNK = 64 * 1024

# WebSocket close codes (4000-4999 are the application's own).
CLOSE_REFUSED = 4400
CLOSE_UNAUTHENTICATED = 4401
CLOSE_FORBIDDEN = 4403
CLOSE_NOT_FOUND = 4404
CLOSE_IDLE = 4408
CLOSE_UNAVAILABLE = 4502
IDLE_TEXT = "Closed after 30 minutes without input"


def exec_command(container: str) -> str:
    """The command run on the host, on its pseudo-terminal: an interactive shell in ``container``."""
    return f"docker exec -it -e TERM=xterm-256color {shlex.quote(container)} sh -c {shlex.quote(_PICK_SHELL)}"


def list_command(instance: Any) -> str:
    return deployer.status_command(instance)


def running_containers(output: str) -> list[str]:
    """The names of the running containers in ``docker ps --format`` output (one JSON object a line), in order."""
    names: list[str] = []
    for line in output.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict) or str(row.get("State", "")).lower() != "running":
            continue
        name = str(row.get("Names", "")).split(",", 1)[0].strip()
        if name and name not in names:
            names.append(name)
    return names


def clamp_size(cols: Any, rows: Any) -> tuple[int, int]:
    """``cols`` x ``rows`` as whole numbers within the limits; the default size for a value that isn't one."""

    def whole(value: Any, low: int, high: int, default: int) -> int:
        if isinstance(value, bool):
            return default
        try:
            number = int(value)
        except (TypeError, ValueError):
            return default
        return max(low, min(high, number))

    return whole(cols, MIN_COLS, MAX_COLS, DEFAULT_COLS), whole(rows, MIN_ROWS, MAX_ROWS, DEFAULT_ROWS)


async def send_message(websocket: WebSocket, kind: str, **fields: Any) -> None:
    """Send one of Slipway's JSON messages, unless the browser has gone."""
    if websocket.application_state != WebSocketState.CONNECTED:
        return
    with suppress(WebSocketDisconnect, RuntimeError, OSError):
        await websocket.send_text(json.dumps({"type": kind, **fields}))


async def refuse(websocket: WebSocket, message: str, code: int) -> None:
    """Say why there is no shell, then close."""
    await send_message(websocket, "error", message=message)
    with suppress(RuntimeError, OSError):
        await websocket.close(code=code)


async def bridge(websocket: WebSocket, process: asyncssh.SSHClientProcess[bytes], *,
                 idle: float = IDLE_SECONDS) -> int | None:
    """Pass bytes between the browser and the terminal until either ends, or the browser sends nothing for ``idle``
    seconds. Returns the shell's exit status when the shell ended, None when the browser left or was idle."""
    idle_out = False

    async def to_browser() -> None:
        while True:
            chunk = await process.stdout.read(OUTPUT_CHUNK)
            if not chunk:
                return
            await websocket.send_bytes(chunk)

    async def from_browser() -> None:
        nonlocal idle_out
        while True:
            try:
                message = await asyncio.wait_for(websocket.receive(), idle)
            except TimeoutError:
                idle_out = True
                return
            if message["type"] == "websocket.disconnect":
                return
            text = message.get("text")
            if text is None:
                raw = message.get("bytes")
                if raw:  # a client may send keystrokes as bytes
                    process.stdin.write(raw[:MAX_INPUT_CHARS])
                continue
            try:
                frame = json.loads(text)
            except ValueError:
                continue
            if not isinstance(frame, dict):
                continue
            if frame.get("type") == "input" and isinstance(frame.get("data"), str):
                process.stdin.write(frame["data"][:MAX_INPUT_CHARS].encode("utf-8", "replace"))
            elif frame.get("type") == "resize":
                cols, rows = clamp_size(frame.get("cols"), frame.get("rows"))
                with suppress(asyncssh.Error, OSError):
                    process.change_terminal_size(cols, rows)

    out = asyncio.create_task(to_browser())
    inp = asyncio.create_task(from_browser())
    try:
        done, _ = await asyncio.wait({out, inp}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in (out, inp):
            task.cancel()
        for task in (out, inp):
            with suppress(asyncio.CancelledError, WebSocketDisconnect, RuntimeError, OSError, asyncssh.Error):
                await task
    # The shell ended (its output closed); not when sending to a browser that had gone failed.
    if out in done and not out.cancelled() and out.exception() is None and not idle_out:
        with suppress(asyncssh.Error, OSError):
            await asyncio.wait_for(process.wait(), 5)
        status = process.exit_status
        await send_message(websocket, "exit", status=status)
        with suppress(RuntimeError, OSError):
            await websocket.close()
        return status
    # The browser left, or was idle: hanging up the terminal ends the shell (and docker exec) on the host.
    process.close()
    if idle_out:
        await refuse(websocket, IDLE_TEXT, CLOSE_IDLE)
    return None

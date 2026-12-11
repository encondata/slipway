"""Authentication, CSRF and permission dependencies shared by the API and web pages."""

from __future__ import annotations

from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request, WebSocket, status
from sqlalchemy.ext.asyncio import AsyncSession

from slipway.core.config import get_settings
from slipway.core.security import safe_equals
from slipway.db.session import get_db
from slipway.services.auth import (
    CSRF_HEADER,
    SESSION_COOKIE,
    AuthContext,
    session_from_cookie,
    token_from_bearer,
)

DB = Annotated[AsyncSession, Depends(get_db)]
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


async def get_optional_auth(request: Request, db: DB) -> AuthContext | None:
    authz = request.headers.get("authorization", "")
    ctx: AuthContext | None = None
    if authz[:7].lower() == "bearer ":
        token = await token_from_bearer(db, authz[7:].strip())
        if token is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired API token")
        ctx = AuthContext(user=token.user, via="token", token=token)
    elif raw := request.cookies.get(SESSION_COOKIE):
        session = await session_from_cookie(db, raw)
        if session is not None:
            ctx = AuthContext(user=session.user, via="session", session=session)
    request.state.auth = ctx
    return ctx


OptionalAuth = Annotated[AuthContext | None, Depends(get_optional_auth)]


async def websocket_auth(db: AsyncSession, websocket: WebSocket) -> AuthContext | None:
    """Who opened ``websocket``: a bearer token, else the session cookie, else None (an invalid token too).

    A browser sends the cookie with a WebSocket from any site, and CSRF headers can't be set on one, so a
    cookie only counts when the Origin is Slipway's own (``same_origin``)."""
    authz = websocket.headers.get("authorization", "")
    if authz[:7].lower() == "bearer ":
        token = await token_from_bearer(db, authz[7:].strip())
        return AuthContext(user=token.user, via="token", token=token) if token is not None else None
    raw = websocket.cookies.get(SESSION_COOKIE)
    if not raw or not same_origin(websocket):
        return None
    session = await session_from_cookie(db, raw)
    return AuthContext(user=session.user, via="session", session=session) if session is not None else None


def same_origin(websocket: WebSocket) -> bool:
    """True when the browser's Origin is the host it connected to, or Slipway's configured base URL. A client
    that sends no Origin isn't a browser, so nothing can ride on its cookie."""
    origin = websocket.headers.get("origin")
    if origin is None:
        return True
    parts = urlsplit(origin)
    base = urlsplit(get_settings().base_url)
    host = websocket.headers.get("host", "")
    return bool(parts.netloc) and (parts.netloc.lower() == host.lower()
                                   or (parts.scheme, parts.netloc.lower()) == (base.scheme, base.netloc.lower()))


async def get_auth(request: Request, ctx: OptionalAuth) -> AuthContext:
    if ctx is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    # Cookie-authenticated writes must echo the per-session CSRF token in a header.
    if ctx.via == "session" and request.method not in SAFE_METHODS:
        sent = request.headers.get(CSRF_HEADER, "")
        if not (ctx.session and safe_equals(sent, ctx.session.csrf_token)):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token missing or invalid")
    return ctx


Auth = Annotated[AuthContext, Depends(get_auth)]


def require(*permissions: str):
    """Dependency factory: ``ctx: Annotated[AuthContext, require(Perm.HOSTS_READ)]``."""

    async def checker(ctx: Auth) -> AuthContext:
        missing = [p for p in permissions if not ctx.can(p)]
        if missing:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Missing permission: {', '.join(missing)}")
        return ctx

    return Depends(checker)


def not_found(what: str = "Resource") -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, f"{what} not found")

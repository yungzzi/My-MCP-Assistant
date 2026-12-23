"""Main FastAPI application combining OAuth 2.1, isolated MCP, and Backwire WSS Hub."""
from __future__ import annotations

import inspect
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from backwire.config import resolve_client_ip
from backwire.router import create_ws_router
from backwire.server import _build_transport_security

from .isolated_hub import DynamicBackwireConfig, IsolatedBackwireHub
from .mcp_server import create_isolated_mcp_server, current_mcp_user
from .oauth import OAuthStore, create_oauth_router
from .users import UserStore


class _OAuthMCPASGIMiddleware:
    """Pure-ASGI OAuth 2.1 bearer authentication wrapper for /mcp (no SSE buffering)."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        oauth_store: OAuthStore,
        user_store: UserStore,
        hub: IsolatedBackwireHub,
        public_base_url: str | None,
        trusted_proxies: list[str],
    ) -> None:
        self.app = app
        self.oauth_store = oauth_store
        self.user_store = user_store
        self.hub = hub
        self.public_base_url = public_base_url
        self.trusted_proxies = trusted_proxies

    def _resource_metadata_url(self, scope: Scope) -> str:
        if self.public_base_url:
            base = self.public_base_url.rstrip("/")
        else:
            headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
            proto = headers.get("x-forwarded-proto", scope.get("scheme", "https")).split(",")[0].strip()
            host = headers.get("x-forwarded-host", headers.get("host", "localhost")).split(",")[0].strip()
            base = f"{proto}://{host}".rstrip("/")
        return f"{base}/.well-known/oauth-protected-resource"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path != "/mcp" and not path.startswith("/mcp/"):
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        client = scope.get("client")
        direct_host = client[0] if client else "unknown"
        peer = resolve_client_ip(direct_host, headers, self.trusted_proxies)
        www_auth = f'Bearer resource_metadata="{self._resource_metadata_url(scope)}"'

        if not await self.hub.rate_limiter.allowed(peer):
            resp = JSONResponse(
                {"error": "too_many_requests", "detail": "too many authentication failures"},
                status_code=429,
                headers={"WWW-Authenticate": www_auth},
            )
            await resp(scope, receive, send)
            return

        authorization = headers.get("authorization", "")
        token = authorization[7:].strip() if authorization[:7].lower() == "bearer " else ""
        token_record = self.oauth_store.verify_access_token(token) if token else None
        if token_record is None or self.user_store.get_active_user(token_record["username"]) is None:
            await self.hub.rate_limiter.failure(peer)
            resp = JSONResponse(
                {"error": "invalid_token", "detail": "OAuth 2.1 bearer token required"},
                status_code=401,
                headers={"WWW-Authenticate": www_auth},
            )
            await resp(scope, receive, send)
            return

        await self.hub.rate_limiter.success(peer)
        ctx_token = current_mcp_user.set(token_record["username"])
        try:
            await self.app(scope, receive, send)
        finally:
            current_mcp_user.reset(ctx_token)


def create_app(
    *,
    users_file: str | Path | None = None,
    oauth_db: str | Path | None = None,
    public_base_url: str | None = None,
    trusted_proxies: list[str] | None = None,
    allowed_hosts: list[str] | None = None,
) -> FastAPI:
    data_dir = Path(os.getenv("MCP_DATA_DIR", "./data"))
    users_path = Path(users_file or os.getenv("MCP_USERS_FILE") or (data_dir / "users.json"))
    db_path = Path(oauth_db or os.getenv("MCP_OAUTH_DB") or (data_dir / "oauth.sqlite3"))
    base_url = public_base_url if public_base_url is not None else (os.getenv("PUBLIC_BASE_URL") or "").strip() or None

    if trusted_proxies is None:
        raw_proxies = os.getenv("TRUSTED_PROXIES", "127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8").strip()
        trusted_proxies = [p.strip() for p in raw_proxies.split(",") if p.strip()]

    if allowed_hosts is None:
        raw_hosts = os.getenv("MCP_ALLOWED_HOSTS", "").strip()
        allowed_hosts = [h.strip() for h in raw_hosts.split(",") if h.strip()]

    user_store = UserStore(users_path)
    oauth_store = OAuthStore(db_path)

    cfg = DynamicBackwireConfig(
        user_store=user_store,
        trusted_proxies=trusted_proxies,
        mcp_allowed_hosts=allowed_hosts,
    )
    hub = IsolatedBackwireHub(cfg, user_store)
    mcp_server = create_isolated_mcp_server(hub)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        session_manager = getattr(mcp_server, "session_manager", None)
        run = getattr(session_manager, "run", None)
        try:
            if callable(run):
                async with run():
                    yield
            else:
                yield
        finally:
            oauth_store.close()

    app = FastAPI(title="MCPAssistant Hub", version="0.1.0", lifespan=lifespan)
    app.state.user_store = user_store
    app.state.oauth_store = oauth_store
    app.state.hub = hub

    @app.get("/healthz")
    async def healthz() -> dict[str, object]:
        return {"ok": True}

    app.include_router(create_ws_router(hub, cfg, path="/ws/terminal"))
    app.include_router(
        create_oauth_router(
            oauth_store=oauth_store,
            user_store=user_store,
            public_base_url=base_url,
            trusted_proxies=trusted_proxies,
            rate_limiter=hub.rate_limiter,
        )
    )

    http_factory = getattr(mcp_server, "streamable_http_app", None) or getattr(mcp_server, "http_app", None)
    if not callable(http_factory):
        raise RuntimeError("Installed mcp SDK does not expose streamable_http_app or http_app")

    settings = getattr(mcp_server, "settings", None)
    if settings is not None:
        if hasattr(settings, "streamable_http_path"):
            settings.streamable_http_path = "/"
        if hasattr(settings, "transport_security"):
            settings.transport_security = _build_transport_security(cfg.mcp_allowed_hosts)

    call_kwargs: dict[str, Any] = {}
    sig_params = inspect.signature(http_factory).parameters
    if "transport_security" in sig_params:
        ts = _build_transport_security(cfg.mcp_allowed_hosts)
        if ts is not None:
            call_kwargs["transport_security"] = ts
    if "stateless_http" in sig_params:
        call_kwargs["stateless_http"] = True

    http_app = http_factory(**call_kwargs)
    route_paths = {getattr(route, "path", "") for route in getattr(http_app, "routes", ())}
    app.mount("/mcp" if "/mcp" not in route_paths else "/", http_app)

    app.add_middleware(
        _OAuthMCPASGIMiddleware,
        oauth_store=oauth_store,
        user_store=user_store,
        hub=hub,
        public_base_url=base_url,
        trusted_proxies=trusted_proxies,
    )
    return app


def app_factory() -> FastAPI:
    return create_app()

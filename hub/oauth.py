"""SQLite-backed OAuth 2.1 Authorization Server for Remote MCP (Gemini / ChatGPT)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from backwire.config import resolve_client_ip
from backwire.hub import AuthRateLimiter

from .users import UserStore


logger = logging.getLogger("uvicorn.error")

AUTH_CODE_TTL = 300          # 5 minutes
ACCESS_TOKEN_TTL = 3600      # 1 hour
REFRESH_TOKEN_TTL = 30 * 86400  # 30 days
CSRF_TOKEN_TTL = 600         # 10 minutes


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _valid_redirect_uri(uri: str) -> bool:
    try:
        parsed = urlparse(uri)
    except Exception:
        return False
    if parsed.fragment:
        return False
    if parsed.scheme == "https" and parsed.netloc:
        return True
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        return True
    return False


def _append_query(uri: str, params: dict[str, str]) -> str:
    parsed = urlparse(uri)
    query_items = list(parse_qsl(parsed.query, keep_blank_values=True))
    query_items.extend((k, v) for k, v in params.items() if v is not None)
    new_query = urlencode(query_items)
    return urlunparse(parsed._replace(query=new_query))


class OAuthStore:
    """SQLite persistence for dynamic clients, auth codes, access & refresh tokens."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_secret_hash TEXT,
                    client_name TEXT NOT NULL,
                    redirect_uris TEXT NOT NULL,
                    grant_types TEXT NOT NULL,
                    token_endpoint_auth_method TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    code_challenge_method TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_access_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_csrf (
                    token_hash TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _cleanup_locked(self, now: float) -> None:
        for table in ("oauth_codes", "oauth_access_tokens", "oauth_refresh_tokens", "oauth_csrf"):
            self._conn.execute(f"DELETE FROM {table} WHERE expires_at < ?", (now,))

    def register_client(
        self,
        *,
        client_name: str,
        redirect_uris: list[str],
        grant_types: list[str],
        token_endpoint_auth_method: str,
    ) -> dict[str, Any]:
        now = time.time()
        client_id = "mcpc_" + secrets.token_urlsafe(18)
        client_secret: str | None = None
        client_secret_hash: str | None = None
        if token_endpoint_auth_method != "none":
            client_secret = "mcps_" + secrets.token_urlsafe(32)
            client_secret_hash = _sha256_hex(client_secret)

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO oauth_clients
                    (client_id, client_secret_hash, client_name, redirect_uris, grant_types, token_endpoint_auth_method, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    client_id,
                    client_secret_hash,
                    client_name,
                    json.dumps(redirect_uris),
                    json.dumps(grant_types),
                    token_endpoint_auth_method,
                    now,
                ),
            )
            self._conn.commit()

        payload: dict[str, Any] = {
            "client_id": client_id,
            "client_id_issued_at": int(now),
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "grant_types": grant_types,
            "response_types": ["code"],
            "token_endpoint_auth_method": token_endpoint_auth_method,
        }
        if client_secret is not None:
            payload["client_secret"] = client_secret
            payload["client_secret_expires_at"] = 0
        return payload

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        if row is None:
            return None
        return {
            "client_id": row["client_id"],
            "client_secret_hash": row["client_secret_hash"],
            "client_name": row["client_name"],
            "redirect_uris": json.loads(row["redirect_uris"]),
            "grant_types": json.loads(row["grant_types"]),
            "token_endpoint_auth_method": row["token_endpoint_auth_method"],
        }

    def issue_csrf(self) -> str:
        raw = secrets.token_urlsafe(24)
        now = time.time()
        with self._lock:
            self._cleanup_locked(now)
            self._conn.execute(
                "INSERT INTO oauth_csrf (token_hash, expires_at) VALUES (?, ?)",
                (_sha256_hex(raw), now + CSRF_TOKEN_TTL),
            )
            self._conn.commit()
        return raw

    def consume_csrf(self, raw: str) -> bool:
        if not raw:
            return False
        now = time.time()
        th = _sha256_hex(raw)
        with self._lock:
            row = self._conn.execute(
                "SELECT expires_at FROM oauth_csrf WHERE token_hash = ?", (th,)
            ).fetchone()
            self._conn.execute("DELETE FROM oauth_csrf WHERE token_hash = ?", (th,))
            self._conn.commit()
        return row is not None and float(row["expires_at"]) >= now

    def create_auth_code(
        self,
        *,
        client_id: str,
        username: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        scope: str,
        resource: str,
    ) -> str:
        code = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._cleanup_locked(now)
            self._conn.execute(
                """
                INSERT INTO oauth_codes
                    (code_hash, client_id, username, redirect_uri, code_challenge, code_challenge_method, scope, resource, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _sha256_hex(code),
                    client_id,
                    username,
                    redirect_uri,
                    code_challenge,
                    code_challenge_method,
                    scope,
                    resource,
                    now + AUTH_CODE_TTL,
                ),
            )
            self._conn.commit()
        return code

    def consume_auth_code(self, code: str) -> dict[str, Any] | None:
        if not code:
            return None
        now = time.time()
        ch = _sha256_hex(code)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM oauth_codes WHERE code_hash = ?", (ch,)
            ).fetchone()
            self._conn.execute("DELETE FROM oauth_codes WHERE code_hash = ?", (ch,))
            self._conn.commit()
        if row is None or float(row["expires_at"]) < now:
            return None
        return dict(row)

    def issue_tokens(
        self,
        *,
        client_id: str,
        username: str,
        scope: str,
        resource: str,
    ) -> dict[str, Any]:
        access_token = "mcpat_" + secrets.token_urlsafe(32)
        refresh_token = "mcprt_" + secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._cleanup_locked(now)
            self._conn.execute(
                """
                INSERT INTO oauth_access_tokens (token_hash, client_id, username, scope, resource, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (_sha256_hex(access_token), client_id, username, scope, resource, now + ACCESS_TOKEN_TTL),
            )
            self._conn.execute(
                """
                INSERT INTO oauth_refresh_tokens (token_hash, client_id, username, scope, resource, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (_sha256_hex(refresh_token), client_id, username, scope, resource, now + REFRESH_TOKEN_TTL),
            )
            self._conn.commit()
        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL,
            "refresh_token": refresh_token,
            "scope": scope,
        }

    def verify_access_token(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT client_id, username, scope, resource, expires_at FROM oauth_access_tokens WHERE token_hash = ?",
                (_sha256_hex(token),),
            ).fetchone()
        if row is None or float(row["expires_at"]) < now:
            return None
        return dict(row)

    def consume_refresh_token(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        now = time.time()
        th = _sha256_hex(token)
        with self._lock:
            row = self._conn.execute(
                "SELECT client_id, username, scope, resource, expires_at FROM oauth_refresh_tokens WHERE token_hash = ?",
                (th,),
            ).fetchone()
            self._conn.execute("DELETE FROM oauth_refresh_tokens WHERE token_hash = ?", (th,))
            self._conn.commit()
        if row is None or float(row["expires_at"]) < now:
            return None
        return dict(row)


def resolve_public_base_url(request: Request, configured_base_url: str | None) -> str:
    if configured_base_url:
        return configured_base_url.rstrip("/")
    proto = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip()
    host = request.headers.get("x-forwarded-host", request.headers.get("host", request.url.netloc)).split(",")[0].strip()
    return f"{proto}://{host}".rstrip("/")


def _render_consent_page(
    *,
    client_name: str,
    redirect_uri: str,
    client_id: str,
    state: str,
    scope: str,
    code_challenge: str,
    code_challenge_method: str,
    resource: str,
    csrf_token: str,
    error_message: str | None = None,
) -> str:
    err_html = (
        f'<div class="err">{html.escape(error_message)}</div>'
        if error_message
        else ""
    )
    e = html.escape
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCP 远程助手授权 / Authorize</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 28px; max-width: 400px; width: 100%; box-shadow: 0 20px 50px rgba(0,0,0,0.4); }}
  h1 {{ font-size: 20px; margin: 0 0 8px; color: #f8fafc; }}
  .sub {{ font-size: 13px; color: #94a3b8; margin-bottom: 18px; line-height: 1.5; }}
  .client-box {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 10px 12px; font-size: 13px; margin-bottom: 18px; word-break: break-all; }}
  label {{ display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }}
  input[type=text], input[type=password] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; margin-bottom: 14px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 14px; }}
  .btns {{ display: flex; gap: 10px; margin-top: 8px; }}
  button {{ flex: 1; padding: 10px; border-radius: 8px; border: 0; font-size: 14px; font-weight: 600; cursor: pointer; }}
  .allow {{ background: #3b82f6; color: white; }}
  .allow:hover {{ background: #2563eb; }}
  .deny {{ background: #334155; color: #cbd5e1; }}
  .err {{ background: #7f1d1d; color: #fecaca; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; }}
</style>
</head>
<body>
<div class="card">
  <h1>授权访问你的本地设备</h1>
  <div class="sub">登录你的 MCP 账号，仅允许该 AI 客户端访问<strong>你名下已连接的设备</strong>。</div>
  <div class="client-box">
    <div><strong>客户端：</strong>{e(client_name)}</div>
    <div><strong>权限范围：</strong>{e(scope or "mcp")}</div>
  </div>
  {err_html}
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="csrf_token" value="{e(csrf_token)}">
    <input type="hidden" name="client_id" value="{e(client_id)}">
    <input type="hidden" name="redirect_uri" value="{e(redirect_uri)}">
    <input type="hidden" name="state" value="{e(state)}">
    <input type="hidden" name="scope" value="{e(scope)}">
    <input type="hidden" name="code_challenge" value="{e(code_challenge)}">
    <input type="hidden" name="code_challenge_method" value="{e(code_challenge_method)}">
    <input type="hidden" name="resource" value="{e(resource)}">
    <label for="username">用户名 / Username</label>
    <input id="username" name="username" type="text" autocomplete="username" required>
    <label for="password">密码 / Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <div class="btns">
      <button type="submit" name="decision" value="deny" class="deny" formnovalidate>拒绝</button>
      <button type="submit" name="decision" value="allow" class="allow">登录并授权</button>
    </div>
  </form>
</div>
</body>
</html>"""


def _extract_client_auth(request: Request, form: dict[str, str]) -> tuple[str | None, str | None]:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
            cid, csec = decoded.split(":", 1)
            return cid, csec
        except Exception:
            return None, None
    return form.get("client_id"), form.get("client_secret")


def create_oauth_router(
    *,
    oauth_store: OAuthStore,
    user_store: UserStore,
    public_base_url: str | None = None,
    trusted_proxies: list[str] | None = None,
    rate_limiter: AuthRateLimiter | None = None,
) -> APIRouter:
    router = APIRouter()
    proxies = trusted_proxies or []
    limiter = rate_limiter or AuthRateLimiter(limit=15)

    def _prm_payload(request: Request) -> dict[str, Any]:
        base = resolve_public_base_url(request, public_base_url)
        return {
            "resource": f"{base}/mcp",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp"],
        }

    @router.get("/.well-known/oauth-protected-resource")
    @router.get("/.well-known/oauth-protected-resource/mcp")
    async def protected_resource_metadata(request: Request) -> JSONResponse:
        return JSONResponse(_prm_payload(request))

    @router.get("/.well-known/oauth-authorization-server")
    @router.get("/.well-known/openid-configuration")
    async def authorization_server_metadata(request: Request) -> JSONResponse:
        base = resolve_public_base_url(request, public_base_url)
        return JSONResponse(
            {
                "issuer": base,
                "authorization_endpoint": f"{base}/oauth/authorize",
                "token_endpoint": f"{base}/oauth/token",
                "registration_endpoint": f"{base}/oauth/register",
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["mcp"],
            }
        )

    @router.post("/oauth/register")
    async def register_client(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_client_metadata", "error_description": "invalid JSON"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)

        redirect_uris = body.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris or not all(
            isinstance(u, str) and _valid_redirect_uri(u) for u in redirect_uris
        ):
            return JSONResponse(
                {"error": "invalid_redirect_uri", "error_description": "redirect_uris must be non-empty valid HTTPS/localhost URIs"},
                status_code=400,
            )

        client_name = str(body.get("client_name") or "MCP Client")[:128]
        grant_types = body.get("grant_types") or ["authorization_code", "refresh_token"]
        if not isinstance(grant_types, list) or not all(isinstance(g, str) for g in grant_types):
            grant_types = ["authorization_code", "refresh_token"]
        if "authorization_code" not in grant_types:
            grant_types = ["authorization_code", *grant_types]

        auth_method = str(body.get("token_endpoint_auth_method") or "client_secret_basic")
        if auth_method not in {"none", "client_secret_post", "client_secret_basic"}:
            auth_method = "none"

        created = oauth_store.register_client(
            client_name=client_name,
            redirect_uris=redirect_uris,
            grant_types=grant_types,
            token_endpoint_auth_method=auth_method,
        )
        logger.info(
            "OAuth DCR registered client_id=%s name=%r auth_method=%s grants=%s uris=%d",
            created["client_id"],
            client_name,
            auth_method,
            grant_types,
            len(redirect_uris),
        )
        return JSONResponse(created, status_code=201)

    @router.get("/oauth/authorize")
    async def authorize_get(request: Request):
        q = request.query_params
        client_id = q.get("client_id", "")
        redirect_uri = q.get("redirect_uri", "")
        response_type = q.get("response_type", "")
        state = q.get("state", "")
        scope = q.get("scope", "mcp")
        code_challenge = q.get("code_challenge", "")
        code_challenge_method = q.get("code_challenge_method", "")
        resource = q.get("resource", "")

        client = oauth_store.get_client(client_id)
        if client is None or redirect_uri not in client["redirect_uris"]:
            return JSONResponse({"error": "invalid_request", "error_description": "unknown client_id or redirect_uri"}, status_code=400)
        if response_type != "code":
            return RedirectResponse(_append_query(redirect_uri, {"error": "unsupported_response_type", "state": state}), status_code=302)
        if not code_challenge or code_challenge_method != "S256":
            return RedirectResponse(
                _append_query(redirect_uri, {"error": "invalid_request", "error_description": "PKCE S256 required", "state": state}),
                status_code=302,
            )

        csrf_token = oauth_store.issue_csrf()
        page = _render_consent_page(
            client_name=client["client_name"],
            redirect_uri=redirect_uri,
            client_id=client_id,
            state=state,
            scope=scope,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            resource=resource,
            csrf_token=csrf_token,
        )
        return HTMLResponse(page, headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"})

    @router.post("/oauth/authorize")
    async def authorize_post(request: Request):
        raw_form = await request.form()
        form = {str(k): str(v) for k, v in raw_form.items()}
        client_id = form.get("client_id", "")
        redirect_uri = form.get("redirect_uri", "")
        state = form.get("state", "")
        scope = form.get("scope", "mcp")
        code_challenge = form.get("code_challenge", "")
        code_challenge_method = form.get("code_challenge_method", "")
        resource = form.get("resource", "")
        decision = form.get("decision", "deny")
        csrf_token = form.get("csrf_token", "")

        client = oauth_store.get_client(client_id)
        if client is None or redirect_uri not in client["redirect_uris"]:
            return JSONResponse({"error": "invalid_request", "error_description": "unknown client_id or redirect_uri"}, status_code=400)

        if not oauth_store.consume_csrf(csrf_token):
            new_csrf = oauth_store.issue_csrf()
            return HTMLResponse(
                _render_consent_page(
                    client_name=client["client_name"],
                    redirect_uri=redirect_uri,
                    client_id=client_id,
                    state=state,
                    scope=scope,
                    code_challenge=code_challenge,
                    code_challenge_method=code_challenge_method,
                    resource=resource,
                    csrf_token=new_csrf,
                    error_message="页面已过期，请重新提交。",
                ),
                status_code=400,
                headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"},
            )

        if decision != "allow":
            params = {"error": "access_denied"}
            if state:
                params["state"] = state
            return RedirectResponse(_append_query(redirect_uri, params), status_code=302)

        direct_host = request.client.host if request.client else "unknown"
        peer = resolve_client_ip(direct_host, request.headers, proxies)
        if not await limiter.allowed(peer):
            new_csrf = oauth_store.issue_csrf()
            return HTMLResponse(
                _render_consent_page(
                    client_name=client["client_name"],
                    redirect_uri=redirect_uri,
                    client_id=client_id,
                    state=state,
                    scope=scope,
                    code_challenge=code_challenge,
                    code_challenge_method=code_challenge_method,
                    resource=resource,
                    csrf_token=new_csrf,
                    error_message="尝试次数过多，请 1 分钟后再试。",
                ),
                status_code=429,
                headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"},
            )

        username = form.get("username", "").strip()
        password = form.get("password", "")
        user = user_store.authenticate_user(username, password)
        if user is None:
            await limiter.failure(peer)
            new_csrf = oauth_store.issue_csrf()
            return HTMLResponse(
                _render_consent_page(
                    client_name=client["client_name"],
                    redirect_uri=redirect_uri,
                    client_id=client_id,
                    state=state,
                    scope=scope,
                    code_challenge=code_challenge,
                    code_challenge_method=code_challenge_method,
                    resource=resource,
                    csrf_token=new_csrf,
                    error_message="用户名或密码错误。",
                ),
                status_code=401,
                headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"},
            )

        await limiter.success(peer)
        code = oauth_store.create_auth_code(
            client_id=client_id,
            username=user.username,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            scope=scope or "mcp",
            resource=resource,
        )
        params = {"code": code}
        if state:
            params["state"] = state
        return RedirectResponse(_append_query(redirect_uri, params), status_code=302)

    @router.post("/oauth/token")
    async def token_endpoint(request: Request) -> JSONResponse:
        ctype = request.headers.get("content-type", "").lower()
        if "application/json" in ctype:
            try:
                raw = await request.json()
                form = {str(k): str(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
            except Exception:
                form = {}
        else:
            raw_form = await request.form()
            form = {str(k): str(v) for k, v in raw_form.items()}

        grant_type = form.get("grant_type", "")
        client_id, client_secret = _extract_client_auth(request, form)
        if not client_id:
            return JSONResponse({"error": "invalid_client", "error_description": "missing client_id"}, status_code=401)
        client = oauth_store.get_client(client_id)
        if client is None:
            return JSONResponse({"error": "invalid_client"}, status_code=401)

        if client["token_endpoint_auth_method"] != "none":
            expected_hash = client["client_secret_hash"] or ""
            if not client_secret or not hmac.compare_digest(_sha256_hex(client_secret), expected_hash):
                return JSONResponse({"error": "invalid_client"}, status_code=401)

        headers = {"Cache-Control": "no-store", "Pragma": "no-cache"}

        if grant_type == "authorization_code":
            code = form.get("code", "")
            redirect_uri = form.get("redirect_uri", "")
            code_verifier = form.get("code_verifier", "")
            record = oauth_store.consume_auth_code(code)
            if record is None:
                return JSONResponse({"error": "invalid_grant", "error_description": "invalid or expired code"}, status_code=400, headers=headers)
            if record["client_id"] != client_id or record["redirect_uri"] != redirect_uri:
                return JSONResponse({"error": "invalid_grant", "error_description": "client_id or redirect_uri mismatch"}, status_code=400, headers=headers)
            if record["code_challenge_method"] != "S256" or not code_verifier:
                return JSONResponse({"error": "invalid_grant", "error_description": "missing code_verifier"}, status_code=400, headers=headers)
            if not hmac.compare_digest(_pkce_s256(code_verifier), record["code_challenge"]):
                return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed"}, status_code=400, headers=headers)
            if user_store.get_active_user(record["username"]) is None:
                return JSONResponse({"error": "invalid_grant", "error_description": "user disabled"}, status_code=400, headers=headers)

            tokens = oauth_store.issue_tokens(
                client_id=client_id,
                username=record["username"],
                scope=record["scope"],
                resource=record["resource"],
            )
            return JSONResponse(tokens, status_code=200, headers=headers)

        if grant_type == "refresh_token":
            refresh_token = form.get("refresh_token", "")
            record = oauth_store.consume_refresh_token(refresh_token)
            if record is None or record["client_id"] != client_id:
                return JSONResponse({"error": "invalid_grant", "error_description": "invalid or expired refresh_token"}, status_code=400, headers=headers)
            if user_store.get_active_user(record["username"]) is None:
                return JSONResponse({"error": "invalid_grant", "error_description": "user disabled"}, status_code=400, headers=headers)

            tokens = oauth_store.issue_tokens(
                client_id=client_id,
                username=record["username"],
                scope=record["scope"],
                resource=record["resource"],
            )
            return JSONResponse(tokens, status_code=200, headers=headers)

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400, headers=headers)

    return router

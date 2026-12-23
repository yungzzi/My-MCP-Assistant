"""End-to-end tests for OAuth 2.1, multi-user isolation, and Streamable HTTP MCP."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "backwire" / "src"))

from backwire.protocol import DeviceHello, DeviceKind  # noqa: E402
from hub.app import create_app  # noqa: E402
from hub.users import hash_device_token, hash_password, save_users_file  # noqa: E402


def _pkce_pair() -> tuple[str, str]:
    verifier = "verifier_" + "a" * 40
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _extract_csrf(html_body: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_body)
    assert m, f"csrf_token not found in HTML: {html_body[:300]}"
    return m.group(1)


def _complete_oauth(client: TestClient, *, username: str, password: str, redirect_uri: str = "https://chatgpt.com/aip/oauth/callback") -> dict:
    reg = client.post(
        "/oauth/register",
        json={
            "client_name": "Test AI Web",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert reg.status_code == 201, reg.text
    client_id = reg.json()["client_id"]

    verifier, challenge = _pkce_pair()
    auth_get = client.get(
        "/oauth/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "state": "xyz123",
            "scope": "mcp",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "https://20.24.114.78/mcp",
        },
        follow_redirects=False,
    )
    assert auth_get.status_code == 200, auth_get.text
    csrf = _extract_csrf(auth_get.text)

    auth_post = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": csrf,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": "xyz123",
            "scope": "mcp",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "https://20.24.114.78/mcp",
            "username": username,
            "password": password,
            "decision": "allow",
        },
        follow_redirects=False,
    )
    assert auth_post.status_code == 302, auth_post.text
    loc = auth_post.headers["location"]
    parsed = urlparse(loc)
    qs = parse_qs(parsed.query)
    assert qs["state"] == ["xyz123"]
    code = qs["code"][0]

    tok = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    assert tok.status_code == 200, tok.text
    payload = tok.json()
    payload["client_id"] = client_id
    return payload


def _parse_mcp_response(resp) -> dict:
    ct = resp.headers.get("content-type", "")
    if "application/json" in ct:
        return resp.json()
    # Streamable HTTP SSE format: lines starting with "data: "
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    raise AssertionError(f"Could not parse MCP response: status={resp.status_code} body={resp.text!r}")


def _make_app(tmp_path: Path):
    users_path = tmp_path / "users.json"
    db_path = tmp_path / "oauth.sqlite3"
    save_users_file(
        users_path,
        {
            "users": {
                "alice": {
                    "password_hash": hash_password("alice-pass-123"),
                    "disabled": False,
                    "devices": {
                        "alice-pc": hash_device_token("alice-dev-token"),
                    },
                },
                "bob": {
                    "password_hash": hash_password("bob-pass-456"),
                    "disabled": False,
                    "devices": {
                        "bob-pc": hash_device_token("bob-dev-token"),
                    },
                },
            }
        },
    )
    app = create_app(
        users_file=users_path,
        oauth_db=db_path,
        public_base_url="https://20.24.114.78",
        trusted_proxies=["127.0.0.1"],
    )
    return app, users_path


def test_oauth_discovery_and_401_challenge(tmp_path: Path):
    app, _ = _make_app(tmp_path)
    with TestClient(app) as client:
        r1 = client.get("/.well-known/oauth-protected-resource")
        assert r1.status_code == 200
        assert r1.json()["resource"] == "https://20.24.114.78/mcp"
        assert r1.json()["authorization_servers"] == ["https://20.24.114.78"]

        r2 = client.get("/.well-known/oauth-protected-resource/mcp")
        assert r2.status_code == 200
        assert r2.json()["resource"] == "https://20.24.114.78/mcp"

        r3 = client.get("/.well-known/oauth-authorization-server")
        assert r3.status_code == 200
        meta = r3.json()
        assert meta["issuer"] == "https://20.24.114.78"
        assert meta["registration_endpoint"] == "https://20.24.114.78/oauth/register"
        assert "S256" in meta["code_challenge_methods_supported"]

        unauth = client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            follow_redirects=False,
        )
        assert unauth.status_code == 401
        assert "resource_metadata=" in unauth.headers["www-authenticate"]


def test_oauth_pkce_refresh_and_user_revocation(tmp_path: Path):
    app, users_path = _make_app(tmp_path)
    with TestClient(app) as client:
        tokens = _complete_oauth(client, username="alice", password="alice-pass-123")
        access = tokens["access_token"]
        refresh = tokens["refresh_token"]
        cid = tokens["client_id"]

        # Must return 200 directly on POST /mcp without 307 redirect!
        init = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {access}",
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
            follow_redirects=False,
        )
        assert init.status_code == 200, f"Unexpected status {init.status_code}: {init.text}"
        parsed = _parse_mcp_response(init)
        assert parsed["result"]["serverInfo"]["name"] == "mcp-assistant"

        # Refresh token rotation
        ref = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": cid,
                "refresh_token": refresh,
            },
        )
        assert ref.status_code == 200
        new_access = ref.json()["access_token"]
        assert new_access != access

        # Reusing old refresh token must fail
        ref_reuse = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": cid,
                "refresh_token": refresh,
            },
        )
        assert ref_reuse.status_code == 400

        # Hot-revoke alice by removing her from users.json
        data = json.loads(users_path.read_text(encoding="utf-8"))
        del data["users"]["alice"]
        save_users_file(users_path, data)

        revoked = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {new_access}",
                "Accept": "application/json, text/event-stream",
            },
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            follow_redirects=False,
        )
        assert revoked.status_code == 401


def test_strict_multi_user_device_isolation(tmp_path: Path):
    app, _ = _make_app(tmp_path)
    hub = app.state.hub

    class DummyWS:
        def __init__(self, device_name: str):
            self.device_name = device_name
            self.received: list[dict] = []

        async def send_json(self, msg: dict):
            self.received.append(msg)
            asyncio.get_running_loop().create_task(
                hub.handle_result(
                    {"id": msg["id"], "result": {"from_device": self.device_name, "tool": msg["tool"]}}
                )
            )

    alice_ws = DummyWS("alice-pc")
    bob_ws = DummyWS("bob-pc")

    # Insert test helper route before the root MCP mount
    async def _reg():
        await hub.register(DeviceHello(name="alice-pc", kind=DeviceKind.headless, capabilities=["read", "shell"]), alice_ws)
        await hub.register(DeviceHello(name="bob-pc", kind=DeviceKind.headless, capabilities=["read", "shell"]), bob_ws)
        return {"ok": True}

    from fastapi.routing import APIRoute
    app.router.routes.insert(0, APIRoute("/_test_register", _reg, methods=["POST"]))

    with TestClient(app) as client:
        alice_tok = _complete_oauth(client, username="alice", password="alice-pass-123")["access_token"]
        bob_tok = _complete_oauth(client, username="bob", password="bob-pass-456")["access_token"]

        assert client.post("/_test_register").status_code == 200

        def call_tool(token: str, tool_name: str, arguments: dict) -> dict:
            resp = client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": arguments},
                },
                follow_redirects=False,
            )
            assert resp.status_code == 200, resp.text
            return _parse_mcp_response(resp)

        # Alice lists devices -> ONLY sees alice-pc
        alice_list = call_tool(alice_tok, "list_devices", {})
        text_a = json.dumps(alice_list)
        assert "alice-pc" in text_a
        assert "bob-pc" not in text_a

        # Bob lists devices -> ONLY sees bob-pc
        bob_list = call_tool(bob_tok, "list_devices", {})
        text_b = json.dumps(bob_list)
        assert "bob-pc" in text_b
        assert "alice-pc" not in text_b

        # Alice calls read_file without device -> routes ONLY to alice-pc
        res_a = call_tool(alice_tok, "read_file", {"path": "hello.txt"})
        assert "alice-pc" in json.dumps(res_a)
        assert len(alice_ws.received) == 1
        assert len(bob_ws.received) == 0

        # Alice explicitly tries to access bob-pc -> DENIED, bob_ws untouched!
        res_cross = call_tool(alice_tok, "read_file", {"path": "secret.txt", "device": "bob-pc"})
        assert res_cross["result"].get("isError") is True or "not authorized" in json.dumps(res_cross).lower()
        assert len(bob_ws.received) == 0


def test_websocket_auth_uses_hot_reloaded_users_json(tmp_path: Path):
    app, _ = _make_app(tmp_path)
    with TestClient(app) as client:
        # Wrong token rejected
        with pytest.raises(Exception):
            with client.websocket_connect(
                "/ws/terminal",
                headers={"Authorization": "Bearer wrong-token", "X-Device-Name": "alice-pc"},
            ) as ws:
                ws.receive_text()

        # Correct device token connects cleanly
        with client.websocket_connect(
            "/ws/terminal",
            headers={"Authorization": "Bearer alice-dev-token", "X-Device-Name": "alice-pc"},
        ) as ws:
            ws.send_json({"type": "hello", "name": "alice-pc", "kind": "headless", "capabilities": ["read", "write"]})
            # Check via alice's OAuth token that alice-pc is online
            alice_tok = _complete_oauth(client, username="alice", password="alice-pass-123")["access_token"]
            resp = client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {alice_tok}",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {"name": "list_devices", "arguments": {}},
                },
                follow_redirects=False,
            )
            assert resp.status_code == 200
            assert "alice-pc" in resp.text

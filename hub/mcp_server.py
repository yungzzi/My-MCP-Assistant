"""Per-user isolated MCP server adapter over IsolatedBackwireHub."""
from __future__ import annotations

import contextvars
import math
from typing import Any

from .isolated_hub import IsolatedBackwireHub

current_mcp_user: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "current_mcp_user", default=None
)

MAX_TIMEOUT = 300.0
MAX_FILE_CHARS = 200_000


def _require_user() -> str:
    username = current_mcp_user.get()
    if not username:
        raise PermissionError("unauthenticated MCP session")
    return username


def _timeout(value: Any) -> float:
    if isinstance(value, bool):
        raise ValueError("timeout must be a finite positive number <= 300")
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout must be a finite positive number <= 300") from exc
    if not math.isfinite(result) or result <= 0 or result > MAX_TIMEOUT:
        raise ValueError("timeout must be a finite positive number <= 300")
    return result


def _max_chars(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_FILE_CHARS:
        raise ValueError(f"max_chars must be a positive integer <= {MAX_FILE_CHARS}")
    return value


def _offset(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("offset must be a non-negative integer")
    return value


def create_isolated_mcp_server(hub: IsolatedBackwireHub) -> Any:
    """Create an MCP server compatible with mcp SDK v1 (FastMCP) and v2 (MCPServer)."""
    try:
        from mcp.server.mcpserver import MCPServer as _ServerCls
        from mcp_types import ToolAnnotations
    except ImportError:
        from mcp.server.fastmcp import FastMCP as _ServerCls  # type: ignore[no-redef]
        from mcp.types import ToolAnnotations

    # Prefer stateless_http=True when supported so web AI clients (Gemini/ChatGPT) survive container restarts gracefully.
    try:
        server = _ServerCls("mcp-assistant", stateless_http=True)
    except TypeError:
        server = _ServerCls("mcp-assistant")

    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
    desktop_input = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

    @server.tool(annotations=read_only)
    async def list_devices() -> list[dict[str, Any]]:
        """List your online local devices, their kinds, and enabled capabilities."""
        username = _require_user()
        return await hub.list_devices_for_user(username)

    @server.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True,
        )
    )
    async def run_command(command: str, device: str | None = None, timeout: int = 60) -> Any:
        """Run a shell command on one of your connected devices (requires --allow-shell on the client)."""
        username = _require_user()
        checked_timeout = _timeout(timeout)
        return await hub.invoke_for_user(
            username,
            "run_bash",
            {"command": command, "timeout": checked_timeout},
            device=device,
            timeout=min(MAX_TIMEOUT, checked_timeout + 5.0),
        )

    @server.tool(annotations=read_only)
    async def read_file(
        path: str,
        device: str | None = None,
        max_chars: int = 16000,
        offset: int = 0,
    ) -> Any:
        """Read a UTF-8 text file on one of your connected devices with optional byte-offset pagination."""
        username = _require_user()
        return await hub.invoke_for_user(
            username,
            "read_file",
            {"path": path, "max_chars": _max_chars(max_chars), "offset": _offset(offset)},
            device=device,
        )

    @server.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False,
        )
    )
    async def write_file(path: str, content: str, device: str | None = None) -> Any:
        """Write a UTF-8 text file on one of your connected devices (requires --allow-write on the client)."""
        username = _require_user()
        return await hub.invoke_for_user(
            username,
            "write_file",
            {"path": path, "content": content},
            device=device,
        )

    @server.tool(annotations=read_only)
    async def screenshot(device: str | None = None) -> Any:
        """Capture a screenshot on one of your connected desktop devices."""
        username = _require_user()
        return await hub.invoke_for_user(username, "screenshot", {}, device=device)

    @server.tool(annotations=desktop_input)
    async def mouse_click(x: int, y: int, button: str = "left", device: str | None = None) -> Any:
        """Click at screen coordinates on one of your connected desktop devices (requires --allow-input)."""
        username = _require_user()
        return await hub.invoke_for_user(
            username, "mouse_click", {"x": x, "y": y, "button": button}, device=device
        )

    @server.tool(annotations=desktop_input)
    async def keyboard_type(text: str, device: str | None = None) -> Any:
        """Type text on one of your connected desktop devices (requires --allow-input)."""
        username = _require_user()
        return await hub.invoke_for_user(username, "keyboard_type", {"text": text}, device=device)

    @server.tool(annotations=desktop_input)
    async def hotkey(keys: list[str], device: str | None = None) -> Any:
        """Trigger a keyboard shortcut on one of your connected desktop devices (requires --allow-input)."""
        username = _require_user()
        return await hub.invoke_for_user(username, "hotkey", {"keys": keys}, device=device)

    @server.tool(annotations=desktop_input)
    async def scroll(
        clicks: int = -3,
        x: int | None = None,
        y: int | None = None,
        device: str | None = None,
    ) -> Any:
        """Scroll vertically on one of your connected desktop devices (requires --allow-input)."""
        username = _require_user()
        return await hub.invoke_for_user(
            username, "scroll", {"clicks": clicks, "x": x, "y": y}, device=device
        )

    return server

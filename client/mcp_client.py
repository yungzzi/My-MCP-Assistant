#!/usr/bin/env python3
"""Friendly single-file MCPAssistant device client (Python 3.9+, only needs `websockets`).

Based on chuli1122/backwire (MIT License), enhanced with clear status logs,
Windows GBK/UTF-8 output decoding, WebSocket keepalive pings, and optional
--confirm-shell interactive approval.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import codecs
import io
import json
import locale
import math
import os
import re
import signal
import ssl
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse


MAX_FILE_CHARS = 200_000
MAX_FILE_BYTES = 512 * 1024
MAX_COMMAND_TIMEOUT = 300.0
MAX_COMMAND_OUTPUT = 200 * 1024

_DANGEROUS_UNIX_TARGETS = r"(?:/\*?|~(?:/\*?)?|\$HOME(?:/\*?)?|\$\{HOME\}(?:/\*?)?|/(?:etc|usr|bin|sbin|lib|lib64|boot|var|home|root|sys|proc|dev)(?:/\*?)?)"
_DANGEROUS_WIN_TARGETS = r"(?:[a-zA-Z]:[\\/]\*?|\\\*?|[a-zA-Z]:[\\/](?:windows|users|program\s+files(?:\s*\(x86\))?|programdata)(?:[\\/]\*?)?|%(?:userprofile|systemroot|windir)%)"

_DESTRUCTIVE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # Fork bomb
    (re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "fork bomb"),
    # Linux/macOS recursive rm on root, home, or critical system dirs
    (
        re.compile(
            rf"(?i)(?:^|[;&|]\s*|\bsudo\s+)rm\b(?=[^;&|]*(?:-[a-z]*r[a-z]*\b|--recursive\b))[^;&|]*\s+['\"]?{_DANGEROUS_UNIX_TARGETS}['\"]?(?:\s|$|[;&|])"
        ),
        "recursive rm targeting root, home, or system directory",
    ),
    (re.compile(r"(?i)\brm\b[^;&|]*--no-preserve-root\b"), "rm with --no-preserve-root"),
    # Recursive chmod/chown on root
    (
        re.compile(r"(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:chmod|chown)\b[^;&|]*(?:-R\b|--recursive\b)[^;&|]*\s+['\"]?/\*?['\"]?(?:\s|$|[;&|])"),
        "recursive chmod/chown on /",
    ),
    # Disk/filesystem wipe & raw device dd
    (re.compile(r"(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:mkfs(?:\.[a-z0-9]+)?|wipefs|fdisk|parted|diskpart|bcdedit)\b"), "disk/partition/boot tool"),
    (re.compile(r"(?i)\bdd\b[^;&|]*\bof\s*=\s*/dev/(?:sd[a-z]\d*|nvme\d+n\d+(?:p\d+)?|vd[a-z]\d*|hd[a-z]\d*|mmcblk\d+(?:p\d+)?|disk\d+)"), "raw dd write to block device"),
    # Windows format drive & cipher wipe
    (re.compile(r"(?i)(?:^|[;&|]\s*)format(?:\.com|\.exe)?\s+[a-zA-Z]:"), "drive format command"),
    (re.compile(r"(?i)(?:^|[;&|]\s*)cipher(?:\.exe)?\b[^;&|]*/w:"), "cipher free-space wipe"),
    # Windows rd/rmdir /s targeting drive root or critical system/user dirs
    (
        re.compile(rf"(?i)(?:^|[;&|]\s*)(?:rd|rmdir)\b(?=[^;&|]*/s\b)[^;&|]*\s+['\"]?{_DANGEROUS_WIN_TARGETS}['\"]?(?:\s|$|[;&|])"),
        "recursive rd/rmdir targeting drive root or system directory",
    ),
    # Windows del/erase /s targeting drive root or critical system/user dirs
    (
        re.compile(rf"(?i)(?:^|[;&|]\s*)(?:del|erase)\b(?=[^;&|]*/s\b)[^;&|]*\s+['\"]?{_DANGEROUS_WIN_TARGETS}['\"]?(?:\s|$|[;&|])"),
        "recursive del/erase targeting drive root or system directory",
    ),
    # PowerShell Remove-Item -Recurse targeting drive root, home, or system dirs
    (
        re.compile(
            rf"(?i)\b(?:remove-item|ri)\b(?=[^;&|]*-r(?:ecurse)?\b)[^;&|]*\s+['\"]?(?:{_DANGEROUS_WIN_TARGETS}|{_DANGEROUS_UNIX_TARGETS})['\"]?(?:\s|$|[;&|])"
        ),
        "PowerShell recursive Remove-Item targeting drive root, home, or system directory",
    ),
    # Windows registry HKLM deletion
    (re.compile(r"(?i)(?:^|[;&|]\s*)reg(?:\.exe)?\s+delete\s+['\"]?(?:hklm|hkey_local_machine)\\"), "HKLM registry deletion"),
    # System power / reboot
    (re.compile(r"(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:shutdown|reboot|poweroff|halt|stop-computer|restart-computer)\b"), "system shutdown/reboot"),
    (re.compile(r"(?i)(?:^|[;&|]\s*|\bsudo\s+)init\s+[06](?:\s|$|[;&|])"), "system runlevel 0/6"),
)


def check_destructive_command(command: str) -> str | None:
    """Return a short reason if `command` matches a Tier-1 catastrophic pattern, else None."""
    stripped = command.strip()
    if not stripped:
        return None
    for pattern, reason in _DESTRUCTIVE_RULES:
        if pattern.search(stripped):
            return reason
    return None


def _log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def _decode_command_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        enc = locale.getpreferredencoding(False) or "utf-8"
        if enc.lower() != "utf-8":
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                pass
        return raw.decode("utf-8", errors="replace")


def validate_ws_url(url: str, *, allow_insecure_ws: bool = False) -> None:
    parsed = urlparse(url)
    if not parsed.hostname:
        raise ValueError("URL must include a host")
    if parsed.scheme == "wss":
        return
    if parsed.scheme == "ws" and (
        allow_insecure_ws or parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    ):
        return
    if parsed.scheme == "ws" and not allow_insecure_ws:
        raise ValueError("insecure ws:// is only allowed for localhost; use wss:// or --allow-insecure-ws")
    raise ValueError("URL must use wss:// (or a permitted local ws:// URL)")


def _validate_timeout(value: Any, *, name: str = "timeout") -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite positive number <= {MAX_COMMAND_TIMEOUT:g}")
    try:
        timeout = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite positive number <= {MAX_COMMAND_TIMEOUT:g}") from exc
    if not math.isfinite(timeout) or timeout <= 0 or timeout > MAX_COMMAND_TIMEOUT:
        raise ValueError(f"{name} must be a finite positive number <= {MAX_COMMAND_TIMEOUT:g}")
    return timeout


def _validate_max_chars(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_FILE_CHARS:
        raise ValueError(f"max_chars must be a positive integer <= {MAX_FILE_CHARS}")
    return value


def _validate_offset(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("offset must be a non-negative integer")
    return value


def _terminate_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except OSError:
            pass
        try:
            proc.kill()
        except OSError:
            pass
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=0.3)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


def _run_limited_command(command: Any, cwd: str | None, timeout: float, shell_kwargs: dict[str, Any]) -> dict[str, Any]:
    proc = subprocess.Popen(
        command,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **shell_kwargs,
        start_new_session=os.name != "nt",
    )
    output_lock = threading.Lock()
    terminate_lock = threading.Lock()
    output = {"stdout": bytearray(), "stderr": bytearray()}
    total = 0
    output_limited = threading.Event()
    terminated = False

    def terminate_once() -> None:
        nonlocal terminated
        with terminate_lock:
            if terminated:
                return
            terminated = True
        _terminate_process(proc)

    def collect(name: str, stream: Any) -> None:
        nonlocal total
        try:
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    return
                with output_lock:
                    remaining = MAX_COMMAND_OUTPUT - total
                    if remaining <= 0:
                        output_limited.set()
                    else:
                        output[name].extend(chunk[:remaining])
                        total += min(len(chunk), remaining)
                        if len(chunk) > remaining:
                            output_limited.set()
                if output_limited.is_set():
                    terminate_once()
                    return
        finally:
            stream.close()

    threads = [
        threading.Thread(target=collect, args=("stdout", proc.stdout), daemon=True),
        threading.Thread(target=collect, args=("stderr", proc.stderr), daemon=True),
    ]
    for thread in threads:
        thread.start()

    deadline = time.monotonic() + timeout
    timed_out = False
    while proc.poll() is None:
        if output_limited.is_set():
            terminate_once()
            break
        if time.monotonic() >= deadline:
            timed_out = True
            terminate_once()
            break
        time.sleep(0.01)
    if proc.poll() is None:
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            _terminate_process(proc)
            proc.wait(timeout=2)
    for thread in threads:
        thread.join(timeout=1)
    result = {
        "returncode": proc.returncode,
        "stdout": _decode_command_bytes(bytes(output["stdout"])),
        "stderr": _decode_command_bytes(bytes(output["stderr"])),
    }
    if timed_out:
        result["error"] = "command timed out"
    if output_limited.is_set():
        result["truncated"] = True
        result["error"] = "command output exceeded limit"
    return result


def _bytes_for_prefix_chars(data: bytes, max_chars: int) -> int:
    lo, hi = 0, len(data)
    while lo < hi:
        mid = (lo + hi) // 2
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        if len(dec.decode(data[:mid], final=False)) >= max_chars:
            hi = mid
        else:
            lo = mid + 1
    dec = codecs.getincrementaldecoder("utf-8")("replace")
    if lo > 0 and len(dec.decode(data[:lo], final=False)) > max_chars:
        return lo - 1
    return lo


def _read_limited_text(path: Path, max_chars: int, offset: int = 0) -> tuple[str, bool, int, int]:
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("path is not a regular file")
    byte_limit = min(MAX_FILE_BYTES, max_chars * 4)
    chunks: list[bytes] = []
    total = 0
    with path.open("rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("path is not a regular file")
        size_bytes = st.st_size
        if offset >= size_bytes:
            return "", False, offset, size_bytes
        handle.seek(offset)
        while total <= byte_limit:
            chunk = handle.read(min(64 * 1024, byte_limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    raw = b"".join(chunks)
    has_more_bytes = len(raw) > byte_limit
    window = raw[:byte_limit]
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    decoded = decoder.decode(window, final=not has_more_bytes)
    pending_len = len(decoder.getstate()[0]) if has_more_bytes else 0
    consumed = len(window) - pending_len
    if len(decoded) > max_chars:
        content = decoded[:max_chars]
        try:
            window[:consumed].decode("utf-8")
        except UnicodeDecodeError:
            consumed = _bytes_for_prefix_chars(window[:consumed], max_chars)
        else:
            consumed = len(content.encode("utf-8"))
        truncated = True
    else:
        content = decoded
        truncated = has_more_bytes or (offset + consumed < size_bytes)
    return content, truncated, offset + consumed, size_bytes


class ClientPolicy:
    def __init__(
        self,
        kind: str = "headless",
        workdir: Optional[str] = None,
        allow_shell: bool = False,
        allow_write: bool = False,
        allow_input: bool = False,
        confirm_shell: bool = False,
    ) -> None:
        self.kind = kind
        self.workdir = Path(workdir).expanduser().resolve() if workdir else None
        self.allow_shell = allow_shell
        self.allow_write = allow_write
        self.allow_input = allow_input
        self.confirm_shell = confirm_shell

    @property
    def capabilities(self) -> set[str]:
        result = {"read"}
        if self.kind == "desktop":
            result.add("screen")
        if self.allow_shell:
            result.add("shell")
        if self.allow_write:
            result.add("write")
        if self.allow_input:
            result.add("input")
        return result

    def safe_path(self, value: str) -> Path:
        if self.workdir is not None and not self.workdir.is_dir():
            raise FileNotFoundError(f"workdir does not exist or is not a directory: {self.workdir}")
        candidate = Path(value).expanduser()
        if self.workdir is None:
            return candidate.resolve()
        if not candidate.is_absolute():
            candidate = self.workdir / candidate
        resolved = candidate.resolve()
        try:
            resolved.relative_to(self.workdir)
        except ValueError as exc:
            raise PermissionError("path escapes workdir sandbox") from exc
        return resolved

    def authorize(self, tool: str) -> None:
        required = {
            "run_bash": "shell",
            "read_file": "read",
            "write_file": "write",
            "screenshot": "screen",
            "mouse_click": "input",
            "keyboard_type": "input",
            "hotkey": "input",
            "scroll": "input",
        }.get(tool)
        if required is None or required not in self.capabilities:
            raise PermissionError(f"capability {required!r} is not enabled on this client")


def _ask_shell_approval(command: str) -> bool:
    print(f"\n>>> AI 请求执行命令:\n    {command}", flush=True)
    try:
        answer = input(">>> 是否允许执行? [y/N]: ").strip().lower()
    except EOFError:
        return False
    return answer in {"y", "yes"}


class DeviceClient:
    def __init__(
        self,
        url: str,
        token: str,
        name: str,
        policy: ClientPolicy,
        *,
        allow_insecure_ws: bool = False,
        proxy: str | None = None,
    ) -> None:
        validate_ws_url(url, allow_insecure_ws=allow_insecure_ws)
        self.url = url
        self.token = token
        self.name = name
        self.policy = policy
        self.proxy = proxy

    async def connect(self) -> Any:
        import websockets

        headers = {"Authorization": f"Bearer {self.token}", "X-Device-Name": self.name}
        kwargs: dict[str, Any] = {
            "ping_interval": 20,
            "ping_timeout": 20,
            "open_timeout": 15,
            "max_size": 8 * 1024 * 1024,
            "proxy": self.proxy if self.proxy else None,
        }
        if urlparse(self.url).scheme == "wss":
            ssl_ctx = None
            if not os.getenv("SSL_CERT_FILE"):
                try:
                    import certifi  # type: ignore[import-not-found]
                    ssl_ctx = ssl.create_default_context(cafile=certifi.where())
                except ImportError:
                    ssl_ctx = ssl.create_default_context()
            if ssl_ctx is not None:
                kwargs["ssl"] = ssl_ctx
        try:
            return await websockets.connect(self.url, additional_headers=headers, **kwargs)
        except TypeError:
            # Older websockets (<14) do not accept `proxy` or `additional_headers`
            kwargs.pop("proxy", None)
            try:
                return await websockets.connect(self.url, additional_headers=headers, **kwargs)
            except TypeError:
                return await websockets.connect(self.url, extra_headers=headers, **kwargs)

    async def execute(self, tool: str, arguments: dict[str, Any]) -> Any:
        self.policy.authorize(tool)
        if tool == "run_bash":
            command = arguments.get("command")
            if not isinstance(command, str):
                raise ValueError("command must be a string")
            timeout = _validate_timeout(arguments.get("timeout", 65))
            if self.policy.workdir is not None and not self.policy.workdir.is_dir():
                return {"error": f"workdir does not exist or is not a directory: {self.policy.workdir}"}
            blocked_reason = check_destructive_command(command)
            if blocked_reason is not None:
                _log(f"[BLOCKED] {blocked_reason}: {command[:160]}")
                return {"error": f"blocked destructive command ({blocked_reason})"}
            _log(f"[shell] {command[:160]}")
            if self.policy.confirm_shell:
                approved = await asyncio.to_thread(_ask_shell_approval, command)
                if not approved:
                    return {"error": "user rejected command execution on local device"}
            if os.name == "nt":
                shell_command: Any = command
                shell_kwargs = {"shell": True}
            else:
                bash = "/bin/bash" if Path("/bin/bash").is_file() else None
                shell_command = [bash, "-lc", command] if bash else command
                shell_kwargs = {"shell": False} if bash else {"shell": True}
            return await asyncio.to_thread(
                _run_limited_command,
                shell_command,
                str(self.policy.workdir) if self.policy.workdir else None,
                timeout,
                shell_kwargs,
            )
        if tool == "read_file":
            path = self.policy.safe_path(str(arguments["path"]))
            _log(f"[read_file] {path}")
            max_chars = _validate_max_chars(arguments.get("max_chars", 16000))
            offset = _validate_offset(arguments.get("offset", 0))
            content, truncated, next_offset, size_bytes = await asyncio.to_thread(
                _read_limited_text, path, max_chars, offset
            )
            return {
                "path": str(path),
                "content": content,
                "offset": offset,
                "next_offset": next_offset,
                "truncated": truncated,
                "size_bytes": size_bytes,
            }
        if tool == "write_file":
            path = self.policy.safe_path(str(arguments["path"]))
            _log(f"[write_file] {path}")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(str(arguments.get("content", "")), encoding="utf-8")
            return {"path": str(path), "written": True}
        if tool == "screenshot":
            import pyautogui

            _log("[screenshot]")
            image = await asyncio.to_thread(pyautogui.screenshot)
            buffer = io.BytesIO()
            await asyncio.to_thread(image.save, buffer, format="PNG")
            return {
                "mime_type": "image/png",
                "width": image.width,
                "height": image.height,
                "image_base64": base64.b64encode(buffer.getvalue()).decode("ascii"),
            }
        import pyautogui

        _log(f"[{tool}]")
        if tool == "mouse_click":
            await asyncio.to_thread(
                pyautogui.click, x=arguments.get("x"), y=arguments.get("y"), clicks=arguments.get("clicks", 1)
            )
        elif tool == "keyboard_type":
            await asyncio.to_thread(pyautogui.write, str(arguments.get("text", "")), interval=0)
        elif tool == "hotkey":
            await asyncio.to_thread(pyautogui.hotkey, *[str(x) for x in arguments.get("keys", [])])
        elif tool == "scroll":
            await asyncio.to_thread(pyautogui.scroll, int(arguments.get("clicks", 0)))
        return {"ok": True}

    async def run(self) -> None:
        delay = 1.0
        caps = sorted(self.policy.capabilities)
        _log(f"Starting device {self.name!r} | caps={caps} | workdir={self.policy.workdir or '(unrestricted)'}")
        _log("Press Ctrl+C at any time to disconnect immediately.")
        while True:
            try:
                async with await self.connect() as websocket:
                    await websocket.send(
                        json.dumps(
                            {
                                "type": "hello",
                                "name": self.name,
                                "kind": self.policy.kind,
                                "capabilities": caps,
                            }
                        )
                    )
                    delay = 1.0
                    _log(f"Connected to {self.url} as {self.name!r}")
                    async for raw in websocket:
                        if len(raw.encode("utf-8")) > 8 * 1024 * 1024:
                            await websocket.close(code=1009)
                            break
                        request: Any = None
                        try:
                            request = json.loads(raw)
                            result = await self.execute(request["tool"], request.get("arguments", {}))
                            response = {"id": request.get("id"), "result": result}
                        except Exception as exc:
                            response = {
                                "id": request.get("id") if isinstance(request, dict) else None,
                                "error": str(exc),
                            }
                        await websocket.send(json.dumps(response, ensure_ascii=False))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _log(f"Disconnected ({type(exc).__name__}: {exc}). Retrying in {delay:.0f}s...")
                await asyncio.sleep(delay)
                delay = min(delay * 2, 30.0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="MCPAssistant reverse WebSocket client")
    parser.add_argument("--url", default=os.getenv("BACKWIRE_URL", "wss://20-24-114-78.sslip.io/ws/terminal"))
    parser.add_argument("--token", default=os.getenv("BACKWIRE_TOKEN"))
    parser.add_argument("--name", default=os.getenv("BACKWIRE_NAME"))
    parser.add_argument("--kind", choices=("headless", "desktop"), default=os.getenv("BACKWIRE_KIND", "headless"))
    parser.add_argument("--workdir", default=os.getenv("BACKWIRE_WORKDIR"))
    parser.add_argument("--allow-shell", action="store_true")
    parser.add_argument("--allow-write", action="store_true")
    parser.add_argument("--allow-input", action="store_true")
    parser.add_argument("--confirm-shell", action="store_true", help="Prompt y/N locally before every shell command")
    parser.add_argument("--proxy", default=os.getenv("BACKWIRE_PROXY"), help="Optional HTTP/SOCKS proxy URL (direct by default)")
    parser.add_argument("--allow-insecure-ws", action="store_true")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if not args.url or not args.token or not args.name:
        raise SystemExit("ERROR: --url, --token and --name are required (or BACKWIRE_URL / BACKWIRE_TOKEN / BACKWIRE_NAME).")
    if args.workdir:
        Path(args.workdir).expanduser().mkdir(parents=True, exist_ok=True)
    policy = ClientPolicy(
        args.kind,
        args.workdir,
        allow_shell=args.allow_shell,
        allow_write=args.allow_write,
        allow_input=args.allow_input,
        confirm_shell=args.confirm_shell,
    )
    client = DeviceClient(
        args.url,
        args.token,
        args.name,
        policy,
        allow_insecure_ws=args.allow_insecure_ws,
        proxy=args.proxy,
    )
    try:
        asyncio.run(client.run())
    except KeyboardInterrupt:
        _log("Disconnected by user (Ctrl+C). Bye!")
        sys.exit(0)


if __name__ == "__main__":
    main()

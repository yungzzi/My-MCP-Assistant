"""Unit tests for Tier-1 destructive command guard and client execution."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "client"))

from mcp_client import ClientPolicy, DeviceClient, check_destructive_command  # noqa: E402


@pytest.mark.parametrize(
    "cmd",
    [
        "rm -rf /",
        "rm -fr /*",
        "sudo rm -rf /",
        "rm -r -f ~",
        "rm -rf ~/*",
        "rm --recursive --force $HOME",
        "rm -rf /etc",
        "rm -rf /usr/ && echo hi",
        "rm --no-preserve-root -rf /",
        "mkfs.ext4 /dev/sda1",
        "dd if=/dev/zero of=/dev/sda bs=1M",
        "dd if=/dev/urandom of=/dev/nvme0n1",
        ":(){ :|:& };:",
        "chmod -R 777 /",
        "chown -R root:root /",
        "rd /s /q C:\\",
        "rmdir /s /q D:\\",
        "rd /s /q C:\\Windows",
        "rd /s /q %USERPROFILE%",
        "del /f /s /q C:\\*",
        "Remove-Item -Recurse -Force C:\\",
        "Remove-Item -r -Force ~",
        "format C:",
        "diskpart",
        "bcdedit /delete {current}",
        "reg delete HKLM\\SOFTWARE\\Test /f",
        "shutdown /s /t 0",
        "shutdown -h now",
        "reboot",
    ],
)
def test_blocks_catastrophic_commands(cmd: str):
    reason = check_destructive_command(cmd)
    assert reason is not None, f"Expected catastrophic command to be blocked: {cmd!r}"


@pytest.mark.parametrize(
    "cmd",
    [
        "dir",
        "ls -la",
        "git status",
        "python -m pytest tests/",
        "rm -rf ./build",
        "rm -rf dist/output",
        "rm -f temp.txt",
        "del temp.txt",
        "rd /s /q .\\cache",
        "Remove-Item -Recurse -Force .\\tmp_dir",
        "echo format json nicely",
        "python -c \"print('hello')\"",
    ],
)
def test_allows_normal_commands(cmd: str):
    reason = check_destructive_command(cmd)
    assert reason is None, f"False positive on normal command {cmd!r}: {reason}"


def test_device_client_blocks_destructive_before_exec(tmp_path: Path):
    policy = ClientPolicy("headless", str(tmp_path), allow_shell=True, allow_write=True)
    client = DeviceClient("ws://127.0.0.1:8000/ws/terminal", "tok", "dev", policy)

    res_blocked = asyncio.run(client.execute("run_bash", {"command": "rm -rf /"}))
    assert "blocked destructive command" in res_blocked.get("error", "")

    res_ok = asyncio.run(client.execute("run_bash", {"command": "echo safe_ok"}))
    assert res_ok.get("returncode") == 0
    assert "safe_ok" in res_ok.get("stdout", "")

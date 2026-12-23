#!/usr/bin/env python3
"""CLI tool to manage users & per-device tokens in data/users.json."""
from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path
from typing import Any

# Allow running directly as `python hub/manage_users.py`
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
_BW_SRC = _ROOT / "backwire" / "src"
if _BW_SRC.is_dir() and str(_BW_SRC) not in sys.path:
    sys.path.insert(0, str(_BW_SRC))

from backwire.protocol import validate_device_name
from hub.users import hash_device_token, hash_password, save_users_file


def _load(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"users": {}}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("users"), dict):
        raise SystemExit(f"Invalid users file format: {path}")
    return data


def _find_device_owner(data: dict[str, Any], device_name: str) -> str | None:
    for uname, entry in data["users"].items():
        if device_name in entry.get("devices", {}):
            return uname
    return None


def cmd_add_user(args: argparse.Namespace) -> None:
    path = Path(args.file)
    data = _load(path)
    if args.username in data["users"]:
        raise SystemExit(f"User {args.username!r} already exists. Use add-device or reset-password.")
    device = args.device or f"{args.username}-pc"
    if not validate_device_name(device):
        raise SystemExit(f"Invalid device name {device!r} (use letters, digits, -, _).")
    owner = _find_device_owner(data, device)
    if owner is not None:
        raise SystemExit(f"Device name {device!r} is already owned by {owner!r}.")

    password = args.password or secrets.token_urlsafe(12)
    raw_device_token = secrets.token_urlsafe(32)
    data["users"][args.username] = {
        "password_hash": hash_password(password),
        "disabled": False,
        "devices": {
            device: hash_device_token(raw_device_token),
        },
    }
    save_users_file(path, data)
    ws_url = args.ws_url.rstrip("/")
    print(f"Created user: {args.username}")
    print(f"  OAuth Username : {args.username}")
    print(f"  OAuth Password : {password}")
    print(f"  Device Name    : {device}")
    print(f"  Device Token   : {raw_device_token}")
    print("")
    print("Client start command:")
    print(
        f'  python mcp_client.py --url "{ws_url}" --name "{device}" --token "{raw_device_token}" --workdir "./work" --allow-write --allow-shell'
    )


def cmd_add_device(args: argparse.Namespace) -> None:
    path = Path(args.file)
    data = _load(path)
    if args.username not in data["users"]:
        raise SystemExit(f"User {args.username!r} not found.")
    if not validate_device_name(args.device):
        raise SystemExit(f"Invalid device name {args.device!r}.")
    owner = _find_device_owner(data, args.device)
    if owner is not None and owner != args.username:
        raise SystemExit(f"Device name {args.device!r} is already owned by {owner!r}.")
    raw_device_token = secrets.token_urlsafe(32)
    data["users"][args.username].setdefault("devices", {})[args.device] = hash_device_token(raw_device_token)
    save_users_file(path, data)
    print(f"Device added/rotated for {args.username}:")
    print(f"  Device Name  : {args.device}")
    print(f"  Device Token : {raw_device_token}")


def cmd_reset_password(args: argparse.Namespace) -> None:
    path = Path(args.file)
    data = _load(path)
    if args.username not in data["users"]:
        raise SystemExit(f"User {args.username!r} not found.")
    password = args.password or secrets.token_urlsafe(12)
    data["users"][args.username]["password_hash"] = hash_password(password)
    save_users_file(path, data)
    print(f"Password reset for {args.username}: {password}")


def cmd_remove_user(args: argparse.Namespace) -> None:
    path = Path(args.file)
    data = _load(path)
    if args.username not in data["users"]:
        raise SystemExit(f"User {args.username!r} not found.")
    del data["users"][args.username]
    save_users_file(path, data)
    print(f"Removed user: {args.username} (effective immediately via hot-reload).")


def cmd_list(args: argparse.Namespace) -> None:
    path = Path(args.file)
    data = _load(path)
    if not data["users"]:
        print("No users configured.")
        return
    for uname, entry in data["users"].items():
        status = "DISABLED" if entry.get("disabled") else "active"
        devs = ", ".join(entry.get("devices", {}).keys()) or "(none)"
        print(f"- {uname} [{status}] -> devices: {devs}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage MCPAssistant Hub users and devices")
    parser.add_argument("--file", default="data/users.json", help="Path to users.json")
    sub = parser.add_subparsers(dest="command", required=True)

    p_add = sub.add_parser("add-user", help="Create a new user with an initial device")
    p_add.add_argument("username")
    p_add.add_argument("--device", help="Device name (default: <username>-pc)")
    p_add.add_argument("--password", help="OAuth password (auto-generated if omitted)")
    p_add.add_argument("--ws-url", default="wss://20-24-114-78.sslip.io/ws/terminal")
    p_add.set_defaults(func=cmd_add_user)

    p_dev = sub.add_parser("add-device", help="Add or rotate a device token for an existing user")
    p_dev.add_argument("username")
    p_dev.add_argument("device")
    p_dev.set_defaults(func=cmd_add_device)

    p_pw = sub.add_parser("reset-password", help="Reset a user's OAuth login password")
    p_pw.add_argument("username")
    p_pw.add_argument("--password", help="New password (auto-generated if omitted)")
    p_pw.set_defaults(func=cmd_reset_password)

    p_rm = sub.add_parser("remove-user", help="Delete a user (revokes OAuth + device tokens immediately)")
    p_rm.add_argument("username")
    p_rm.set_defaults(func=cmd_remove_user)

    p_ls = sub.add_parser("list-users", help="List all configured users and devices")
    p_ls.set_defaults(func=cmd_list)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

"""User & device store backed by users.json with mtime hot-reload."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from backwire.protocol import validate_device_name


PBKDF2_ITERATIONS = 200_000


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iter_s, salt, digest_hex = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_s)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations)
        return hmac.compare_digest(dk.hex(), digest_hex.lower())
    except Exception:
        return False


def hash_device_token(raw_token: str) -> str:
    return "sha256:" + hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def verify_device_token(presented: str | None, stored: str | None) -> bool:
    if not presented or not stored:
        return False
    if stored.startswith("sha256:"):
        try:
            actual = hashlib.sha256(presented.encode("utf-8")).hexdigest()
        except UnicodeEncodeError:
            return False
        return hmac.compare_digest(actual, stored[7:].lower())
    return hmac.compare_digest(presented, stored)


@dataclass(frozen=True)
class UserRecord:
    username: str
    password_hash: str
    disabled: bool = False
    devices: dict[str, str] = field(default_factory=dict)  # device_name -> token (plaintext or sha256:...)


class UserStore:
    """Thread-safe users.json loader with automatic mtime hot-reload."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self._mtime_ns: int | None = None
        self._users: dict[str, UserRecord] = {}
        self._device_to_user: dict[str, str] = {}
        self._device_tokens: dict[str, str] = {}
        self.reload(force=True)

    def reload(self, *, force: bool = False) -> None:
        with self._lock:
            if not self.path.exists():
                self._users = {}
                self._device_to_user = {}
                self._device_tokens = {}
                self._mtime_ns = None
                return
            st = self.path.stat()
            if not force and self._mtime_ns == st.st_mtime_ns:
                return
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            users_raw = raw.get("users", {}) if isinstance(raw, dict) else {}
            users: dict[str, UserRecord] = {}
            device_to_user: dict[str, str] = {}
            device_tokens: dict[str, str] = {}

            for username, entry in users_raw.items():
                if not isinstance(username, str) or not username.strip():
                    raise ValueError(f"invalid username: {username!r}")
                if not isinstance(entry, dict):
                    raise ValueError(f"user {username!r} must be an object")
                pw_hash = str(entry.get("password_hash", ""))
                disabled = bool(entry.get("disabled", False))
                devs_raw = entry.get("devices", {})
                if not isinstance(devs_raw, dict):
                    raise ValueError(f"devices for {username!r} must be an object")
                devs: dict[str, str] = {}
                for dev_name, dev_token in devs_raw.items():
                    if not isinstance(dev_name, str) or not validate_device_name(dev_name):
                        raise ValueError(f"invalid device name {dev_name!r} for user {username!r}")
                    if not isinstance(dev_token, str) or not dev_token:
                        raise ValueError(f"empty token for device {dev_name!r}")
                    if dev_name in device_to_user:
                        raise ValueError(
                            f"duplicate device name {dev_name!r} across users {device_to_user[dev_name]!r} and {username!r}"
                        )
                    devs[dev_name] = dev_token
                    if not disabled:
                        device_to_user[dev_name] = username
                        device_tokens[dev_name] = dev_token
                users[username] = UserRecord(
                    username=username,
                    password_hash=pw_hash,
                    disabled=disabled,
                    devices=devs,
                )

            self._users = users
            self._device_to_user = device_to_user
            self._device_tokens = device_tokens
            self._mtime_ns = st.st_mtime_ns

    def authenticate_user(self, username: str, password: str) -> UserRecord | None:
        self.reload()
        with self._lock:
            user = self._users.get(username)
            if user is None or user.disabled:
                return None
            if not verify_password(password, user.password_hash):
                return None
            return user

    def get_active_user(self, username: str) -> UserRecord | None:
        self.reload()
        with self._lock:
            user = self._users.get(username)
            if user is None or user.disabled:
                return None
            return user

    def allowed_devices(self, username: str) -> set[str]:
        self.reload()
        with self._lock:
            user = self._users.get(username)
            if user is None or user.disabled:
                return set()
            return set(user.devices.keys())

    def authenticate_device(self, device_name: str, presented_token: str | None) -> bool:
        self.reload()
        with self._lock:
            expected = self._device_tokens.get(device_name)
            return verify_device_token(presented_token, expected)

    def owner_of_device(self, device_name: str) -> str | None:
        self.reload()
        with self._lock:
            return self._device_to_user.get(device_name)

    def all_device_tokens(self) -> dict[str, str]:
        self.reload()
        with self._lock:
            return dict(self._device_tokens)


def save_users_file(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    content = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    tmp.write_text(content, encoding="utf-8")
    if os.name != "nt":
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    tmp.replace(path)

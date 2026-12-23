"""Strict per-user isolated Backwire config and hub wrappers."""
from __future__ import annotations

from typing import Any

from backwire.config import BackwireConfig
from backwire.hub import BackwireHub, DeviceSession
from backwire.protocol import DeviceKind, public_capabilities

from .users import UserStore


class DynamicBackwireConfig(BackwireConfig):
    """BackwireConfig delegating device token verification to hot-reloading UserStore."""

    _user_store: UserStore

    def __init__(self, user_store: UserStore, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        object.__setattr__(self, "_user_store", user_store)

    def authenticate(self, device_name: str, presented: str | None) -> bool:
        store: UserStore = object.__getattribute__(self, "_user_store")
        return store.authenticate_device(device_name, presented)


class IsolatedBackwireHub(BackwireHub):
    """BackwireHub enforcing strict per-user device isolation (no cross-user fallback)."""

    def __init__(self, config: BackwireConfig, user_store: UserStore) -> None:
        super().__init__(config)
        self.user_store = user_store

    async def list_devices_for_user(self, username: str) -> list[dict[str, Any]]:
        allowed = self.user_store.allowed_devices(username)
        if not allowed:
            return []
        async with self._lock:
            sessions = [s for s in self._sessions.values() if s.name in allowed]
        return [
            {
                "name": s.name,
                "kind": s.kind.value,
                "capabilities": public_capabilities(s.capabilities),
            }
            for s in sessions
        ]

    async def _choose(self, device: str | None) -> DeviceSession:
        # Never allow silent fallback to an arbitrary device when a specific device was requested.
        if not device:
            raise LookupError("device must be explicitly resolved per user")
        async with self._lock:
            selected = self._sessions.get(device)
        if selected is None:
            raise LookupError(f"device {device!r} is offline")
        return selected

    async def resolve_device_for_user(self, username: str, requested_device: str | None) -> str:
        allowed = self.user_store.allowed_devices(username)
        if not allowed:
            raise PermissionError("your account has no authorized devices configured")

        if requested_device:
            if requested_device not in allowed:
                raise PermissionError(f"device {requested_device!r} is not authorized for your account")
            async with self._lock:
                if requested_device not in self._sessions:
                    raise LookupError(f"device {requested_device!r} is offline; start your local client first")
            return requested_device

        async with self._lock:
            online = [s for s in self._sessions.values() if s.name in allowed]
        if not online:
            raise LookupError("no online devices for your account; start your local client first")
        if len(online) == 1:
            return online[0].name
        for session in online:
            if session.kind is DeviceKind.desktop:
                return session.name
        return online[0].name

    async def invoke_for_user(
        self,
        username: str,
        tool: str,
        arguments: dict[str, Any] | None = None,
        *,
        device: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        target_device = await self.resolve_device_for_user(username, device)
        return await self.invoke(tool, arguments, device=target_device, timeout=timeout)

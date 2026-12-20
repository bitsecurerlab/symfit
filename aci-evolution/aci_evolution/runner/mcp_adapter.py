from __future__ import annotations

import importlib
import os
import time
import uuid
from pathlib import Path
from typing import Any

from dynamiq.errors import InvalidStateError
from dynamiq.instrumentation.recording import (
    RecordingBackend,
    reset_parent_call_id,
    set_parent_call_id,
)
from dynamiq.mcp_server import (
    MCP_LOCKED_QEMU_PATH_ENV,
    MCP_TOOL_CATEGORIES,
    InteractiveAnalysisMcpServer,
    ToolSpec,
    _install_shutdown_hooks,
    _start_parent_watchdog,
    run_stdio,
)


class _ExtensionSessionProxy:
    """Transparent proxy around slotted AnalysisSession injecting MCP qemu_config."""

    def __init__(self, session: Any, default_qemu_config: Any) -> None:
        self._session = session
        self._default_qemu_config = default_qemu_config

    def start(self, target: str, args: list[str] | None = None,
              cwd: str | None = None,
              qemu_config: dict[str, Any] | None = None) -> dict[str, Any]:
        merged = self._default_qemu_config()
        if isinstance(qemu_config, dict):
            merged.update(qemu_config)
        locked = os.getenv(MCP_LOCKED_QEMU_PATH_ENV)
        if isinstance(locked, str) and locked.strip():
            merged["qemu_user_path"] = locked.strip()
        try:
            return self._session.start(target=target, args=args, cwd=cwd, qemu_config=merged)
        except InvalidStateError as exc:
            if "session already started" not in str(exc):
                raise
            self._session.close()
            return self._session.start(target=target, args=args, cwd=cwd, qemu_config=merged)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)


class InterfaceMcpServer(InteractiveAnalysisMcpServer):
    """Dynamiq's base MCP server with one read-only versioned extension bundle."""

    _PRIMITIVE_CATEGORIES: tuple[str, ...] = tuple(
        cat for cat in MCP_TOOL_CATEGORIES if cat != "workflows"
    )

    @staticmethod
    def _primitives_only_enabled() -> bool:
        # ACI Evolution controls higher-level workflow tools strictly via the
        # versioned `aci_interface` bundle so baseline stays pure primitives
        # and evolved bundles never duplicate promoted Dynamiq workflows.
        return True

    def __init__(self) -> None:
        self._interface_module = importlib.import_module("aci_interface")
        self._ext_tools: dict[str, ToolSpec] = {}
        self._extension_names: set[str] = set()
        custom_cats = getattr(self._interface_module, "MCP_BASE_CATEGORIES", None)
        self._allow_dynamic_primitives = custom_cats is not None
        if custom_cats is not None:
            # Allow an interface bundle to scope base primitive categories (e.g.
            # ("debug",) for the lean `core` profile) while keeping workflows
            # strictly owned by `aci_interface.mcp_tools()`.
            filtered = tuple(c for c in custom_cats if c != "workflows")
            super().__init__(categories=filtered)
        else:
            super().__init__()
        self._init_api_log()
        self._extension_proxy_session_id: int | None = None
        self._extension_proxy: _ExtensionSessionProxy | None = None
        ext_tools: dict[str, ToolSpec] = {}
        for raw in self._interface_module.mcp_tools():
            if not isinstance(raw, dict):
                raise TypeError("interface mcp_tools entries must be objects")
            name = raw.get("name")
            description = raw.get("description")
            schema = raw.get("inputSchema")
            if not isinstance(name, str) or not name.startswith("aci_"):
                raise ValueError("extension tool names must use the aci_ prefix")
            if name in self._tools or name in self._extension_names:
                raise ValueError(f"duplicate interface tool name: {name}")
            if not isinstance(description, str) or not isinstance(schema, dict):
                raise TypeError(f"invalid tool definition for {name}")
            ext_tools[name] = ToolSpec(name, description, schema)
            self._extension_names.add(name)
        self._ext_tools = ext_tools
        self._rebuild_enabled_tools()

    def _rebuild_enabled_tools(self) -> None:
        super()._rebuild_enabled_tools()
        if getattr(self, "_allow_dynamic_primitives", False) and (
            len(set(self._enabled_categories) & set(self._PRIMITIVE_CATEGORIES))
            < len(self._PRIMITIVE_CATEGORIES)
        ):
            self._tools[self._enable_tools_spec.name] = self._enable_tools_spec
        else:
            self._tools.pop("enable_tools", None)
        ext_tools = getattr(self, "_ext_tools", None)
        if ext_tools:
            # Place workflow extensions first in tools/list for lower scanning friction.
            self._tools = {**ext_tools, **self._tools}

    def _handle_enable_tools(self, arguments: dict[str, Any]) -> dict[str, Any]:
        if not self._allow_dynamic_primitives:
            return self._tool_error("unknown tool: enable_tools")
        raw = arguments.get("categories")
        if not isinstance(raw, list) or not raw:
            return self._tool_error("enable_tools requires non-empty list `categories`")
        requested: list[str] = []
        for item in raw:
            if not isinstance(item, str) or not item.strip():
                return self._tool_error("each entry in `categories` must be a non-empty string")
            token = item.strip().lower()
            if token == "all":
                requested.extend(self._PRIMITIVE_CATEGORIES)
            elif token == "workflows":
                continue
            elif token in self._PRIMITIVE_CATEGORIES:
                requested.append(token)
            else:
                return self._tool_error(
                    f"unknown category: {token!r}; valid categories: {', '.join(self._PRIMITIVE_CATEGORIES)}, all"
                )
        before_tools = set(self._tools.keys())
        merged = list(self._enabled_categories)
        for cat in requested:
            if cat not in merged:
                merged.append(cat)
        self._enabled_categories = tuple(merged)
        self._rebuild_enabled_tools()
        added_tools = sorted((set(self._tools.keys()) - before_tools) - {"enable_tools"})
        list_changed = bool(added_tools) or ("enable_tools" in before_tools and "enable_tools" not in self._tools)
        if list_changed:
            self._pending_notifications.append({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        remaining = [cat for cat in self._PRIMITIVE_CATEGORIES if cat not in self._enabled_categories]
        return self._tool_ok(
            {
                "ok": True,
                "command": "enable_tools",
                "result": {
                    "enabled_categories": list(self._enabled_categories),
                    "remaining_categories": remaining,
                    "added_tools": added_tools,
                    "tool_count": len(self._tools),
                    "list_changed": list_changed,
                },
            }
        )

    @staticmethod
    def _init_api_log() -> None:
        log_path = os.environ.get("DYNAMIQ_API_LOG")
        if not log_path:
            return
        path = Path(log_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(fd)

    def _default_extension_qemu_config(self) -> dict[str, Any]:
        cfg: dict[str, Any] = {
            "launch": True,
            "instrumentation_rpc_timeout": self._rpc_timeout,
        }
        locked = os.getenv(MCP_LOCKED_QEMU_PATH_ENV) or os.getenv("DYNAMIQ_QEMU_USER")
        if isinstance(locked, str) and locked.strip():
            cfg["qemu_user_path"] = locked.strip()
        return cfg

    def _get_extension_proxy(self, session: Any) -> Any:
        if not callable(getattr(session, "start", None)):
            return session
        sid = id(session)
        if self._extension_proxy is None or self._extension_proxy_session_id != sid:
            self._extension_proxy = _ExtensionSessionProxy(session, self._default_extension_qemu_config)
            self._extension_proxy_session_id = sid
        return self._extension_proxy

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "enable_tools":
            return self._handle_enable_tools(arguments)
        if name not in self._extension_names:
            return super()._call_tool(name, arguments)
        recorder = None
        ext_call_id = f"aci-{uuid.uuid4().hex[:12]}"
        started = time.monotonic()
        token = set_parent_call_id(ext_call_id)
        try:
            session = self._ensure_session()
            recorder = session.backend._recorder if isinstance(getattr(session, "backend", None), RecordingBackend) else None
            proxy = self._get_extension_proxy(session)
            result = self._interface_module.call_tool(name, arguments, proxy)
            if recorder is not None:
                recorder.reopen()
                recorder.emit(name, (), arguments, started, result=result,
                              layer="aci_extension", call_id=ext_call_id, parent_call_id=None)
            if isinstance(result, dict) and "content" in result:
                return result
            if isinstance(result, dict) and {"ok", "command", "result"}.issubset(result.keys()):
                return self._tool_ok(result)
            return self._tool_ok({"ok": True, "command": name, "result": result})
        except KeyError as exc:
            if recorder is not None:
                recorder.reopen()
                recorder.emit(name, (), arguments, started, error=exc,
                              layer="aci_extension", call_id=ext_call_id, parent_call_id=None)
            return self._tool_error(f"missing required argument: {exc.args[0]}")
        except Exception as exc:  # noqa: BLE001
            if recorder is not None:
                recorder.reopen()
                recorder.emit(name, (), arguments, started, error=exc,
                              layer="aci_extension", call_id=ext_call_id, parent_call_id=None)
            return self._tool_error(str(exc))
        finally:
            reset_parent_call_id(token)


def main() -> int:
    server = InterfaceMcpServer()
    _install_shutdown_hooks(server)
    _start_parent_watchdog(server)
    return run_stdio(server)


if __name__ == "__main__":
    raise SystemExit(main())

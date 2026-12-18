from __future__ import annotations

import importlib
import os
from pathlib import Path
from typing import Any

from dynamiq.mcp_server import (
    InteractiveAnalysisMcpServer,
    ToolSpec,
    _install_shutdown_hooks,
    _start_parent_watchdog,
    run_stdio,
)


class InterfaceMcpServer(InteractiveAnalysisMcpServer):
    """Dynamiq's base MCP server with one read-only versioned extension bundle."""

    def __init__(self) -> None:
        super().__init__()
        self._init_api_log()
        self._interface_module = importlib.import_module("aci_interface")
        self._extension_names: set[str] = set()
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
            self._tools[name] = ToolSpec(name, description, schema)
            self._extension_names.add(name)

    @staticmethod
    def _init_api_log() -> None:
        log_path = os.environ.get("DYNAMIQ_API_LOG")
        if not log_path:
            return
        path = Path(log_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(fd)

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name not in self._extension_names:
            return super()._call_tool(name, arguments)
        try:
            session = self._ensure_session()
            result = self._interface_module.call_tool(name, arguments, session)
            if isinstance(result, dict) and "content" in result:
                return result
            return self._tool_ok(result if isinstance(result, dict) else {"result": result})
        except KeyError as exc:
            return self._tool_error(f"missing required argument: {exc.args[0]}")
        except Exception as exc:  # noqa: BLE001
            return self._tool_error(str(exc))


def main() -> int:
    server = InterfaceMcpServer()
    _install_shutdown_hooks(server)
    _start_parent_watchdog(server)
    return run_stdio(server)


if __name__ == "__main__":
    raise SystemExit(main())

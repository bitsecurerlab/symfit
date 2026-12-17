"""Optional ACI tool extensions; the frozen baseline intentionally adds none."""

from __future__ import annotations

from typing import Any


def mcp_tools() -> list[dict[str, Any]]:
    return []


def call_tool(name: str, arguments: dict[str, Any], session: Any) -> Any:
    raise KeyError(f"unknown interface extension tool: {name}")

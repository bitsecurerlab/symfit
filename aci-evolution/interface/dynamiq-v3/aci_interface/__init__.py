"""Dynamiq v3 ACI interface delegating directly to promoted dynamiq.workflows.concolic."""

from __future__ import annotations

from typing import Any

from dynamiq.workflows.concolic import (
    call_workflow_tool as _call_workflow_tool,
    workflow_tool_specs as _workflow_tool_specs,
)

_NAME_TO_WORKFLOW = {
    "aci_concolic_search": "concolic_search",
    "aci_probe_target": "probe_target",
    "aci_probe_stdin": "probe_target",
}


def mcp_tools() -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    for spec in _workflow_tool_specs():
        renamed = dict(spec)
        if renamed.get("name") == "concolic_search":
            renamed["name"] = "aci_concolic_search"
        elif renamed.get("name") == "probe_target":
            renamed["name"] = "aci_probe_target"
        specs.append(renamed)
    return specs


def call_tool(name: str, arguments: dict[str, Any], session: Any) -> dict[str, Any]:
    mapped = _NAME_TO_WORKFLOW.get(name, name)
    return _call_workflow_tool(mapped, arguments, session)

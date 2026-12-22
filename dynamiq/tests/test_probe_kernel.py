from __future__ import annotations

from typing import Any

import pytest

from dynamiq.mcp_server import InteractiveAnalysisMcpServer
from dynamiq.workflows.kernel import resolve_kernel_target, run_probe_kernel


class _FakeKernelSession:
    def __init__(self, advance_results: list[dict[str, Any]], *, memory: dict[int, bytes] | None = None) -> None:
        self._advance_results = list(advance_results)
        self._memory = dict(memory or {})
        self.breakpoints: list[int] = [0xFFFFFFFF81001000]
        self.breakpoint_conditions: dict[int, dict[str, Any]] = {0xFFFFFFFF81001000: {"privilege": 0}}
        self.stdin_writes: list[str] = []
        self.symbolized_mem: list[tuple[str, int, str | None]] = []
        self.symbolized_regs: list[tuple[str, str | None]] = []
        self.restored_snapshots: list[str] = []
        self._modules = {"target": {"load_base": 0xFFFFFFFFA0000000, "path": "/tmp/target.ko"}}
        self._symbols = {
            ("target", "target_main"): 0xFFFFFFFFA0000200,
            ("target", "tc_buf"): 0xFFFFFFFFA0003000,
            ("target", "tc_len"): 0xFFFFFFFFA0003008,
            (None, "tc_write"): 0xFFFFFFFFA0000100,
        }

    def _is_system_mode(self) -> bool:
        return True

    def _resolve_module(self, name: str) -> dict[str, Any]:
        return self._modules[name]

    def _resolve_symbol_breakpoint(self, symbol: str, module: str | None) -> tuple[int, dict[str, Any]]:
        return self._symbols[(module, symbol)], {"symbol": symbol, "module": module}

    def restore_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        self.restored_snapshots.append(snapshot_id)
        return {"result": {"snapshot_id": snapshot_id}}

    def bp_clear(self) -> dict[str, Any]:
        self.breakpoints.clear()
        self.breakpoint_conditions.clear()
        return {"result": {}}

    def bp_add(self, address: str, **kwargs: Any) -> dict[str, Any]:
        val = int(address, 0)
        if val not in self.breakpoints:
            self.breakpoints.append(val)
        if kwargs:
            self.breakpoint_conditions[val] = dict(kwargs)
        return {"result": {"address": hex(val), "armed": True}}

    def bp_del(self, address: str) -> dict[str, Any]:
        val = int(address, 0)
        if val in self.breakpoints:
            self.breakpoints.remove(val)
        self.breakpoint_conditions.pop(val, None)
        return {"result": {}}

    def _stream_cursor(self, _name: str) -> int:
        return 0

    def write_stdin(self, data: str, symbolic: bool = False) -> dict[str, Any]:
        assert symbolic is False
        self.stdin_writes.append(data)
        return {"result": {"written": len(data)}}

    def advance(self, **kwargs: Any) -> dict[str, Any]:
        del kwargs
        return {"result": self._advance_results.pop(0)}

    def read_memory(self, address: str, size: int) -> dict[str, Any]:
        raw = self._memory[int(address, 0)][:size]
        return {"result": {"bytes": raw.hex()}}

    def get_registers(self, names: list[str] | None = None) -> dict[str, Any]:
        del names
        return {"result": {"registers": {"rip": "0xffffffffa00005f0", "rsi": "0x13370003", "cpl": "0x0"}}}

    def symbolize_memory(self, address: str, size: int, name: str | None = None) -> dict[str, Any]:
        self.symbolized_mem.append((address, size, name))
        return {"result": {"address": address, "size": size}}

    def symbolize_register(self, register: str, name: str | None = None) -> dict[str, Any]:
        self.symbolized_regs.append((register, name))
        return {"result": {"register": register}}

    def recent_path_constraints(self, limit: int = 128) -> dict[str, Any]:
        del limit
        return {"result": {"constraints": [{"pc": "0xffffffffa0000300", "label": "0x5", "taken": True}]}}

    def backtrace(self, max_frames: int = 16) -> dict[str, Any]:
        del max_frames
        return {"result": {"frames": [{"index": 0, "pc": "0xffffffffa00005f0", "symbol": "reach_error [target]"}]}}


def test_resolve_kernel_target_forms() -> None:
    session = _FakeKernelSession([])
    assert resolve_kernel_target(session, "0xffffffffa00005f0") == 0xFFFFFFFFA00005F0
    assert resolve_kernel_target(session, "target+0x5f0") == 0xFFFFFFFFA00005F0
    assert resolve_kernel_target(session, "target:target_main") == 0xFFFFFFFFA0000200
    assert resolve_kernel_target(session, "tc_write") == 0xFFFFFFFFA0000100


def test_probe_kernel_symbolic_buffer_and_register() -> None:
    mem = {
        0xFFFFFFFFA0003000: (0xFFFF888000550000).to_bytes(8, "little"),
        0xFFFFFFFFA0003008: (400).to_bytes(8, "little"),
    }
    session = _FakeKernelSession(
        [
            {"stop_reason": "breakpoint", "pc": "0xffffffffa0000200", "matched": False, "cursor": 10, "stdout": ""},
            {"stop_reason": "breakpoint", "pc": "0xffffffffa00005f0", "matched": False, "cursor": 20, "stdout": "hit"},
        ],
        memory=mem,
    )
    out = run_probe_kernel(
        {
            "snapshot_id": "booted",
            "trigger_command": "feed {input_hex}",
            "input_hex": "01020304",
            "target_addresses": ["target+0x5f0"],
            "symbolize_at": "target:target_main",
            "symbolize_buffer": "[target:tc_buf]",
            "symbolize_length": "[target:tc_len]",
            "symbolize_register": "rsi",
            "include_registers": True,
            "include_backtrace": True,
        },
        session,
    )
    assert session.restored_snapshots == ["booted"]
    assert session.stdin_writes == ["feed 01020304\n"]
    assert session.symbolized_mem == [("0xffff888000550000", 400, "input")]
    assert session.symbolized_regs == [("rsi", "reg_rsi")]
    assert out["matched"] is True
    assert out["stop_reason"] == "target"
    assert out["matched_address"] == "0xffffffffa00005f0"
    assert out["symbolized"] == {"address": "0xffff888000550000", "size": 400, "register": "rsi"}
    assert out["constraint_count"] == 1
    assert out["backtrace"][0]["symbol"] == "reach_error [target]"
    assert out["registers"]["cpl"] == "0x0"
    # Caller's original breakpoint was restored.
    assert session.breakpoints == [0xFFFFFFFF81001000]


def test_probe_kernel_completion_without_hit() -> None:
    session = _FakeKernelSession(
        [{"stop_reason": "stdout_match", "pc": "0xffffffff81000100", "matched": True, "cursor": 30, "stdout": "status=aborted\n/ # "}]
    )
    out = run_probe_kernel(
        {
            "trigger_command": "feed 0000",
            "target_addresses": ["target+0x5f0"],
        },
        session,
    )
    assert out["matched"] is False
    assert out["stop_reason"] == "completed"
    assert "status=aborted" in out["stdout"]


def test_mcp_probe_kernel_category_gating() -> None:
    core = InteractiveAnalysisMcpServer(profile="core")
    assert "probe_kernel" not in core._tools

    enable_resp = core.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "enable_tools", "arguments": {"categories": ["system"]}},
        }
    )
    assert enable_resp is not None and not enable_resp["result"]["isError"]
    assert "probe_kernel" in core._tools

    prims = InteractiveAnalysisMcpServer(profile="primitives")
    assert "probe_kernel" not in prims._tools

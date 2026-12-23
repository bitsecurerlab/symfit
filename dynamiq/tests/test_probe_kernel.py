from __future__ import annotations

from typing import Any

import pytest

from dynamiq.mcp_server import InteractiveAnalysisMcpServer
from dynamiq.workflows.kernel import resolve_kernel_target, run_kernel_concolic_search, run_probe_kernel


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
    assert "kernel_concolic_search" not in prims._tools
    assert "kernel_concolic_search" in core._tools


def test_kernel_concolic_search_tracks_base_offset_and_solves() -> None:
    """Multi-iteration mock: verifies base_offset subtraction and constraint delta slicing."""
    secret = bytes([0x41, 0x42, 0x43, 0x44])

    class _MockConcolicKernelSession:
        def __init__(self) -> None:
            self.breakpoints: list[int] = []
            self.breakpoint_conditions: dict[int, dict[str, Any]] = {}
            self.next_base_offset = 0
            self.all_constraints: list[dict[str, Any]] = []
            self.label_to_solve: dict[str, list[dict[str, int]]] = {}
            self.current_input = b""
            self.current_base = 0
            self.leg = 0
            self.snapshots: list[str] = []

        def _is_system_mode(self) -> bool:
            return True

        def _resolve_module(self, name: str) -> dict[str, Any]:
            assert name == "target"
            return {"load_base": 0xFFFFFFFFA0000000, "size": 0x4000, "path": "/tmp/target.ko"}

        def _resolve_symbol_breakpoint(self, symbol: str, module: str | None) -> tuple[int, dict[str, Any]]:
            table = {
                ("target", "target_main"): 0xFFFFFFFFA0000200,
                ("target", "tc_buf"): 0xFFFFFFFFA0003000,
            }
            return table[(module, symbol)], {}

        def restore_snapshot(self, sid: str) -> dict[str, Any]:
            self.snapshots.append(sid)
            return {"result": {"snapshot_id": sid}}

        def bp_clear(self) -> dict[str, Any]:
            self.breakpoints.clear()
            return {"result": {}}

        def bp_add(self, address: str, **kwargs: Any) -> dict[str, Any]:
            del kwargs
            self.breakpoints.append(int(address, 0))
            return {"result": {"armed": True}}

        def bp_del(self, address: str) -> dict[str, Any]:
            val = int(address, 0)
            if val in self.breakpoints:
                self.breakpoints.remove(val)
            return {"result": {}}

        def _stream_cursor(self, _name: str) -> int:
            return 0

        def write_stdin(self, data: str, symbolic: bool = False) -> dict[str, Any]:
            del symbolic
            hex_part = data.strip().split()[-1]
            self.current_input = bytes.fromhex(hex_part)
            self.leg = 0
            return {"result": {"written": len(data)}}

        def read_memory(self, address: str, size: int) -> dict[str, Any]:
            assert int(address, 0) == 0xFFFFFFFFA0003000
            return {"result": {"bytes": (0xFFFF888000550000).to_bytes(size, "little").hex()}}

        def symbolize_memory(self, address: str, size: int, name: str | None = None) -> dict[str, Any]:
            del address, name
            self.current_base = self.next_base_offset
            self.next_base_offset += size
            return {"result": {"size": size, "base_offset": self.current_base}}

        def advance(self, **kwargs: Any) -> dict[str, Any]:
            del kwargs
            self.leg += 1
            if self.leg == 1:
                return {"result": {"stop_reason": "breakpoint", "pc": "0xffffffffa0000200", "matched": False, "cursor": 1}}
            # Leg 2: compare byte by byte against secret
            for idx, expected in enumerate(secret):
                lbl = f"0x{len(self.all_constraints) + 1:x}"
                matched_byte = self.current_input[idx] == expected
                self.all_constraints.append(
                    {"pc": hex(0xFFFFFFFFA0000300 + idx * 4), "label": lbl, "taken": matched_byte, "exportable": True}
                )
                if not matched_byte:
                    self.label_to_solve[lbl] = [{"offset": self.current_base + idx, "value": expected}]
                    return {"result": {"stop_reason": "stdout_match", "pc": "0xffffffff81000100", "matched": True, "cursor": 2}}
            return {"result": {"stop_reason": "breakpoint", "pc": "0xffffffffa00005f0", "matched": False, "cursor": 2}}

        def recent_path_constraints(self, limit: int = 128) -> dict[str, Any]:
            newest_first = list(reversed(self.all_constraints))[:limit]
            return {"result": {"constraints": newest_first, "count": len(newest_first), "total": len(self.all_constraints)}}

        def solve_path_constraint(self, label: str, negate: bool = True) -> dict[str, Any]:
            del negate
            assigns = self.label_to_solve.get(label)
            if assigns:
                return {"result": {"status": "sat", "assignments": assigns}}
            return {"result": {"status": "unsat", "assignments": []}}

    session = _MockConcolicKernelSession()
    res = run_kernel_concolic_search(
        {
            "trigger_command": "feed {input_hex}",
            "target_addresses": ["target+0x5f0"],
            "symbolize_at": "target:target_main",
            "symbolize_buffer": "[target:tc_buf]",
            "input_length": 4,
            "snapshot_id": "booted",
            "max_iterations": 10,
        },
        session,
    )
    assert res["reached"] is True, res
    assert res["input_hex"] == secret.hex()
    assert res["stats"]["iterations"] == 5  # 0000 -> 4100 -> 4142 -> 414243 -> 41424344
    assert len(session.snapshots) == 5


def test_cfg_branch_distance_relocates_live_module_pc() -> None:
    from dynamiq.workflows.kernel import _cfg_branch_distance

    # Rizin .text at 0x080000a0, live module .text at 0xffffffffa0000000
    delta = 0x080000A0 - 0xFFFFFFFFA0000000
    guidance = {
        "delta": delta,
        "fn_list": [0x080000A0, 0x08000200],
        "dist_map": {0x080000A0: 3, 0x08000200: 1},
        "edge_dist": {(0x08000100, True): 2, (0x08000100, False): 9},
        "inf": 100000,
    }
    assert _cfg_branch_distance(guidance, 0xFFFFFFFFA0000060, True) == 2
    assert _cfg_branch_distance(guidance, 0xFFFFFFFFA0000060, False) == 9
    # Fallback to enclosing function distance * 100 when opaddr is not in edge_dist
    assert _cfg_branch_distance(guidance, 0xFFFFFFFFA00001A0, True) == 100


def test_probe_kernel_emits_actionable_hint_on_miss() -> None:
    session = _FakeKernelSession(
        advance_results=[
            {"stop_reason": "stdout_match", "pc": "0xffffffff81000000", "matched": True, "cursor": 20, "stdout": "/ # "},
        ]
    )
    res = run_probe_kernel(
        {
            "trigger_command": "feed 00",
            "target_addresses": ["target+0x5f0"],
            "symbolize_at": "target:target_main",
            "symbolize_buffer": "[target:tc_buf]",
            "symbolize_length": "[target:tc_len]",
        },
        session,
    )
    assert res["matched"] is False
    assert res["stop_reason"] == "entry_missed"
    assert "symbolize_at" in res.get("hint", "")


def test_maybe_pre_resolve_expr_skips_register_offsets() -> None:
    from dynamiq.workflows.kernel import _maybe_pre_resolve_expr

    class _StrictSession:
        def _resolve_module(self, name: str) -> dict[str, Any]:
            raise AssertionError(f"should not resolve register as module: {name}")

    resolved: dict[str, int] = {}
    for expr in ("rdi+8", "rsi+0x10", "rbp-0x20", "[rsp+0x18]", "x0+8"):
        _maybe_pre_resolve_expr(_StrictSession(), expr, resolved)
    assert resolved == {}


def test_kernel_concolic_search_supports_symbolize_register() -> None:
    class _RegConcolicSession:
        def __init__(self) -> None:
            self.breakpoints: list[int] = []
            self.breakpoint_conditions: dict[int, dict[str, Any]] = {}
            self.next_base = 0
            self.constraints: list[dict[str, Any]] = []
            self.current_cmd = 0
            self.leg = 0

        def _is_system_mode(self) -> bool:
            return True

        def _resolve_module(self, name: str) -> dict[str, Any]:
            return {"load_base": 0xFFFFFFFFC0000000, "size": 0x4000}

        def _resolve_symbol_breakpoint(self, symbol: str, module: str | None) -> tuple[int, dict[str, Any]]:
            return 0xFFFFFFFFC0000060, {}

        def bp_clear(self) -> dict[str, Any]:
            self.breakpoints.clear()
            return {"result": {}}

        def bp_add(self, address: str, **kwargs: Any) -> dict[str, Any]:
            self.breakpoints.append(int(address, 0))
            return {"result": {}}

        def bp_del(self, address: str) -> dict[str, Any]:
            return {"result": {}}

        def _stream_cursor(self, _name: str) -> int:
            return 0

        def write_stdin(self, data: str, symbolic: bool = False) -> dict[str, Any]:
            self.current_cmd = int.from_bytes(bytes.fromhex(data.strip().split()[-1]), "little")
            self.leg = 0
            return {"result": {}}

        def symbolize_register(self, register: str, name: str | None = None) -> dict[str, Any]:
            assert register == "rsi"
            base = self.next_base
            self.next_base += 8
            return {"result": {"register": register, "base_offset": base}}

        def advance(self, **kwargs: Any) -> dict[str, Any]:
            self.leg += 1
            if self.leg == 1:
                return {"result": {"stop_reason": "breakpoint", "pc": "0xffffffffc0000060", "matched": False, "cursor": 1}}
            if self.current_cmd == 0x13370005:
                return {"result": {"stop_reason": "breakpoint", "pc": "0xffffffffc00000d2", "matched": False, "cursor": 2}}
            self.constraints.append(
                {"pc": "0xffffffffc00000c5", "label": "0x1", "taken": False, "exportable": True}
            )
            return {"result": {"stop_reason": "stdout_match", "pc": "0xffffffff81000000", "matched": True, "cursor": 2}}

        def recent_path_constraints(self, limit: int = 128) -> dict[str, Any]:
            return {"result": {"constraints": list(reversed(self.constraints))[:limit], "total": len(self.constraints)}}

        def solve_path_constraint(self, label: str, negate: bool = True) -> dict[str, Any]:
            target_bytes = (0x13370005).to_bytes(4, "little")
            return {"result": {"status": "sat", "assignments": [{"offset": i, "value": b} for i, b in enumerate(target_bytes)]}}

    res = run_kernel_concolic_search(
        {
            "trigger_command": "lk_trig angus {input_hex}",
            "target_addresses": ["angus+0xd2"],
            "symbolize_at": "angus:module_ioctl",
            "symbolize_register": "rsi",
            "input_length": 4,
            "seed_hex": "99003713",
            "max_iterations": 4,
        },
        _RegConcolicSession(),
    )
    assert res["reached"] is True
    assert res["input_hex"] == "05003713"
    assert res["mode"] == "directed"


def test_kernel_concolic_search_coverage_mode_builds_corpus() -> None:
    class _CovSession:
        def __init__(self) -> None:
            self.breakpoints: list[int] = []
            self.breakpoint_conditions: dict[int, dict[str, Any]] = {}
            self.constraints: list[dict[str, Any]] = []
            self.cur = 0
            self.leg = 0

        def _is_system_mode(self) -> bool:
            return True

        def _resolve_symbol_breakpoint(self, symbol: str, module: str | None) -> tuple[int, dict[str, Any]]:
            return 0x4008005C, {}

        def bp_clear(self) -> dict[str, Any]:
            self.breakpoints.clear()
            return {"result": {}}

        def bp_add(self, address: str, **kwargs: Any) -> dict[str, Any]:
            self.breakpoints.append(int(address, 0))
            return {"result": {}}

        def bp_del(self, address: str) -> dict[str, Any]:
            return {"result": {}}

        def _stream_cursor(self, _name: str) -> int:
            return 0

        def write_stdin(self, data: str, symbolic: bool = False) -> dict[str, Any]:
            self.cur = bytes.fromhex(data.strip().split()[-1])[0]
            self.leg = 0
            return {"result": {}}

        def symbolize_register(self, register: str, name: str | None = None) -> dict[str, Any]:
            return {"result": {"register": register, "base_offset": 0}}

        def advance(self, **kwargs: Any) -> dict[str, Any]:
            self.leg += 1
            if self.leg == 1:
                return {"result": {"stop_reason": "breakpoint", "pc": "0x4008005c", "matched": False, "cursor": 1}}
            self.constraints.append(
                {"pc": "0x40080070", "label": f"0x{len(self.constraints)+1}", "taken": self.cur == 0x41, "exportable": True}
            )
            return {"result": {"stop_reason": "stdout_match", "pc": "0x40080100", "matched": True, "cursor": 2}}

        def recent_path_constraints(self, limit: int = 128) -> dict[str, Any]:
            return {"result": {"constraints": list(reversed(self.constraints))[:limit], "total": len(self.constraints)}}

        def solve_path_constraint(self, label: str, negate: bool = True) -> dict[str, Any]:
            return {"result": {"status": "sat", "assignments": [{"offset": 0, "value": 0x41}]}}

    res = run_kernel_concolic_search(
        {
            "trigger_command": "feed {input_hex}",
            "symbolize_at": "dispatch",
            "symbolize_register": "x0",
            "input_length": 1,
            "max_iterations": 4,
        },
        _CovSession(),
    )
    assert res["mode"] == "coverage"
    assert res["reached"] is False
    assert res["stats"]["unique_edges"] == 2
    assert len(res["corpus"]) == 2
    assert [c["input_hex"] for c in res["corpus"]] == ["00", "41"]

"""System-mode kernel analysis workflows (probe_kernel) over AnalysisSession."""

from __future__ import annotations

import bisect
import heapq
import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from dynamiq.cfg import PersistentBinaryCFG, find_rizin_binary
from dynamiq.errors import InvalidStateError


_REG_EXPR_RE = re.compile(r"^%?([a-zA-Z][a-zA-Z0-9_]*)\s*(?:([+-])\s*(0x[0-9a-fA-F]+|\d+))?$")
_MOD_OFFSET_RE = re.compile(r"^([a-zA-Z0-9_.-]+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)$")
_MAX_SYMBOLIZE_LENGTH = 65536
_DEFAULT_TIMEOUT = 20.0
_MAX_TIMEOUT = 120.0
_DEFAULT_CONSTRAINT_LIMIT = 128
_MAX_CONSTRAINT_LIMIT = 512
_DEFAULT_INPUT_LENGTH = 32
_MAX_INPUT_LENGTH = 4096
_DEFAULT_MAX_ITERATIONS = 64
_MAX_ITERATIONS_CAP = 256
_DEFAULT_MAX_SOLVES = 256
_MAX_SOLVES_CAP = 640
_DEFAULT_MAX_FLIPS_PER_RUN = 3
_MAX_FLIPS_PER_RUN_CAP = 8
_DEFAULT_TIME_BUDGET_S = 90.0
_MAX_TIME_BUDGET_S = 180.0
_UNSAT_PC_CIRCUIT_BREAKER = 6


def kernel_workflow_tool_specs() -> list[dict[str, Any]]:
    """Return MCP tool specifications for system-mode kernel workflows."""
    return [
        {
            "name": "probe_kernel",
            "description": (
                "Single-run concrete or symbolic probe inside a booted system-mode Linux VM. "
                "Optionally restores a snapshot, resolves target/entry addresses (hex, 'module+0xoff', "
                "'module:symbol', or kernel symbol), arms persistent ring-0 breakpoints, sends a guest "
                "trigger command over serial, optionally symbolizes a kernel buffer or register at "
                "symbolize_at, and runs until any target address, avoid address, completion marker, or timeout. "
                "Returns matched status, resolved addresses, serial output, path constraints, and optional "
                "registers, backtrace, or disassembly."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "trigger_command": {
                        "type": "string",
                        "minLength": 1,
                        "description": (
                            "Guest shell command to trigger the target kernel path "
                            "(e.g. 'feed 01020304' or 'feed {input_hex}' when input_hex is set)."
                        ),
                    },
                    "target_addresses": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "description": (
                            "Goal breakpoints: hex address ('0xffffffffa00005f0'), "
                            "'module+0xoffset' ('target+0x5f0'), 'module:symbol', or kernel symbol."
                        ),
                    },
                    "avoid_addresses": {
                        "type": "array",
                        "items": {"type": "string"},
                        "default": [],
                        "description": "Optional early-stop avoid breakpoints (same target syntax).",
                    },
                    "input_hex": {
                        "type": ["string", "null"],
                        "description": "Optional hex bytes substituted into '{input_hex}' in trigger_command.",
                    },
                    "snapshot_id": {
                        "type": ["string", "null"],
                        "description": "Optional VM snapshot to restore before probing.",
                    },
                    "symbolize_at": {
                        "type": ["string", "null"],
                        "description": (
                            "Optional entry breakpoint where symbolize_buffer / symbolize_register is applied "
                            "(hex, 'module+0xoffset', 'module:symbol', or symbol)."
                        ),
                    },
                    "symbolize_buffer": {
                        "type": ["string", "null"],
                        "description": (
                            "Guest buffer address expression evaluated at symbolize_at: register ('rsi', 'rsp+0x10'), "
                            "dereference ('[rsi]', '[target:tc_buf]', '[0xffffffffa0003000]'), or hex address."
                        ),
                    },
                    "symbolize_length": {
                        "type": ["integer", "string", "null"],
                        "description": (
                            "Byte count to symbolize at symbolize_buffer: positive int (up to 65536), "
                            "register ('rdx'), or pointer deref ('[target:tc_len]')."
                        ),
                    },
                    "symbolize_register": {
                        "type": ["string", "null"],
                        "description": "Optional register to symbolize at symbolize_at (e.g. 'rsi' for ioctl cmd).",
                    },
                    "privilege": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "default": 0,
                        "description": "Privilege filter for probe breakpoints (0 = ring-0 kernel; null = any).",
                    },
                    "completion_marker": {
                        "type": "string",
                        "default": "/ # ",
                        "description": "Serial output marker indicating the trigger command finished.",
                    },
                    "timeout": {
                        "type": "number",
                        "minimum": 0.5,
                        "maximum": _MAX_TIMEOUT,
                        "default": _DEFAULT_TIMEOUT,
                        "description": "Timeout in seconds for each execution leg.",
                    },
                    "constraint_limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_CONSTRAINT_LIMIT,
                        "default": _DEFAULT_CONSTRAINT_LIMIT,
                        "description": "Max newest path constraints to return when symbolizing.",
                    },
                    "include_registers": {
                        "type": "boolean",
                        "default": False,
                        "description": "Include register values at stop.",
                    },
                    "include_backtrace": {
                        "type": "boolean",
                        "default": False,
                        "description": "Include passive kernel backtrace at stop.",
                    },
                    "disassemble_count": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 64,
                        "default": 0,
                        "description": "Disassemble N instructions at stop PC if > 0.",
                    },
                },
                "required": ["trigger_command", "target_addresses"],
                "additionalProperties": False,
            },
        },
        {
            "name": "kernel_concolic_search",
            "description": (
                "Automated bounded concolic SMT search inside a booted system-mode Linux VM. "
                "Iteratively delivers candidate inputs via trigger_command ('{input_hex}'), breaks at "
                "symbolize_at, symbolizes the kernel input buffer (tracking per-iteration base_offset), "
                "collects new path constraints, solves negated branches with Z3 (including parallel patch "
                "merging), and explores until any target_addresses breakpoint is reached or budgets expire. "
                "Omit target_addresses (or pass []) to run coverage mode, maximizing unique edges and returning a corpus + dynamic indirect edges. "
                "Optionally restores snapshot_id before each iteration for stateful drivers."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "trigger_command": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Guest shell command with '{input_hex}' placeholder (e.g. 'feed {input_hex}').",
                    },
                    "target_addresses": {
                        "type": "array",
                        "items": {"type": "string"},
                        "default": [],
                        "description": "Goal breakpoints (hex, 'module+0xoff', 'module:symbol', or symbol). Omit or pass [] for coverage exploration mode.",
                    },
                    "avoid_addresses": {
                        "type": "array",
                        "items": {"type": "string"},
                        "default": [],
                        "description": "Optional early-stop avoid breakpoints (same target syntax).",
                    },
                    "symbolize_at": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Entry breakpoint where the kernel input buffer is symbolized.",
                    },
                    "symbolize_buffer": {
                        "type": ["string", "null"],
                        "description": "Guest buffer address expression at symbolize_at (reg, reg+off, '[ptr]', '[mod:sym]', or hex).",
                    },
                    "symbolize_length": {
                        "type": ["integer", "string", "null"],
                        "description": "Optional byte count expression at symbolize_at (defaults to input_length).",
                    },
                    "symbolize_register": {
                        "type": ["string", "null"],
                        "description": "Optional register to symbolize at symbolize_at (e.g. 'rsi' for ioctl cmd) instead of symbolize_buffer.",
                    },
                    "input_length": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_INPUT_LENGTH,
                        "default": _DEFAULT_INPUT_LENGTH,
                        "description": "Exact candidate input byte length.",
                    },
                    "seed_hex": {
                        "type": ["string", "null"],
                        "description": "Optional initial hex seed prefix.",
                    },
                    "seed_utf8": {
                        "type": ["string", "null"],
                        "description": "Optional initial UTF-8 seed prefix.",
                    },
                    "fill_byte": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 255,
                        "default": 0,
                        "description": "Fill/pad byte 0-255 (default 0).",
                    },
                    "snapshot_id": {
                        "type": ["string", "null"],
                        "description": "Optional VM snapshot to restore before each iteration.",
                    },
                    "focus_module": {
                        "type": ["string", "null"],
                        "description": "Optional loaded module name to prioritize branch flips within.",
                    },
                    "privilege": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "default": 0,
                        "description": "Privilege filter for breakpoints (0 = ring-0 kernel; null = any).",
                    },
                    "completion_marker": {
                        "type": "string",
                        "default": "/ # ",
                        "description": "Serial output marker indicating the trigger command finished.",
                    },
                    "max_iterations": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_ITERATIONS_CAP,
                        "default": _DEFAULT_MAX_ITERATIONS,
                    },
                    "max_solves": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_SOLVES_CAP,
                        "default": _DEFAULT_MAX_SOLVES,
                    },
                    "max_flips_per_run": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_FLIPS_PER_RUN_CAP,
                        "default": _DEFAULT_MAX_FLIPS_PER_RUN,
                    },
                    "constraint_limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_CONSTRAINT_LIMIT,
                        "default": _DEFAULT_CONSTRAINT_LIMIT,
                    },
                    "step_timeout": {
                        "type": "number",
                        "minimum": 0.5,
                        "maximum": _MAX_TIMEOUT,
                        "default": _DEFAULT_TIMEOUT,
                    },
                    "time_budget_s": {
                        "type": "number",
                        "minimum": 1.0,
                        "maximum": _MAX_TIME_BUDGET_S,
                        "default": _DEFAULT_TIME_BUDGET_S,
                    },
                },
                "required": ["trigger_command", "symbolize_at"],
                "additionalProperties": False,
            },
        },
    ]


def _unwrap_result(response: Any) -> dict[str, Any]:
    if not isinstance(response, dict):
        return {}
    result = response.get("result")
    if isinstance(result, dict):
        return result
    return response


def _parse_hex_or_int(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError(f"expected integer, got bool {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value.strip(), 0)
    raise ValueError(f"invalid integer value: {value!r}")


def resolve_kernel_target(session: Any, spec: str) -> int:
    """Resolve a target spec (hex, 'module+0xoff', 'module:symbol', or symbol) to an int address."""
    text = str(spec).strip()
    if not text:
        raise ValueError("empty target address specification")

    # 1. Literal hex / integer address
    if text.startswith(("0x", "0X")) or text.isdigit():
        return int(text, 0)

    # 2. module+offset (e.g. "target+0x5f0")
    mod_off = _MOD_OFFSET_RE.match(text)
    if mod_off:
        mod_name, off_str = mod_off.group(1), mod_off.group(2)
        resolved = session._resolve_module(mod_name)
        return int(resolved["load_base"]) + int(off_str, 0)

    # 3. module:symbol (e.g. "target:tc_buf")
    if ":" in text:
        mod_name, sym_name = text.split(":", 1)
        addr, _ = session._resolve_symbol_breakpoint(sym_name.strip(), mod_name.strip() or None)
        return int(addr)

    # 4. Bare symbol name
    addr, _ = session._resolve_symbol_breakpoint(text, None)
    return int(addr)


def _read_u64(session: Any, address: int) -> int:
    res = _unwrap_result(session.read_memory(hex(address), 8))
    raw_hex = res.get("bytes")
    if not isinstance(raw_hex, str) or len(raw_hex) < 16:
        raise InvalidStateError(f"failed to read 8-byte pointer at {hex(address)}")
    return int.from_bytes(bytes.fromhex(raw_hex[:16]), byteorder="little", signed=False)


def _evaluate_value_expr(
    session: Any,
    expr: str | int,
    *,
    resolved_symbols: dict[str, int] | None = None,
) -> int:
    """Evaluate a literal, register (+ offset), symbol, or '[...]' dereference at a paused stop."""
    if isinstance(expr, int) and not isinstance(expr, bool):
        return expr
    text = str(expr).strip()
    if not text:
        raise ValueError("empty expression")

    deref = False
    if text.startswith("[") and text.endswith("]"):
        deref = True
        text = text[1:-1].strip()

    value: int | None = None
    # 1. Pre-resolved symbol/target map (important at breakpoint stops where guest_exec is disallowed)
    if resolved_symbols and text in resolved_symbols:
        value = resolved_symbols[text]
    # 2. Literal hex / decimal
    if value is None and (text.startswith(("0x", "0X")) or text.isdigit()):
        value = int(text, 0)
    # 3. Register or register +/- offset
    if value is None:
        m = _REG_EXPR_RE.match(text)
        if m:
            reg_name = m.group(1).lower()
            sign = m.group(2)
            off_str = m.group(3)
            offset = int(off_str, 0) if off_str else 0
            if sign == "-":
                offset = -offset
            regs_res = _unwrap_result(session.get_registers([reg_name]))
            regs = regs_res.get("registers", regs_res)
            if isinstance(regs, dict):
                for k, v in regs.items():
                    if str(k).lower() == reg_name:
                        value = _parse_hex_or_int(v) + offset
                        break
    # 4. Fallback: try resolving as a cached kernel symbol (e.g. module:symbol)
    if value is None:
        value = resolve_kernel_target(session, text)

    if deref:
        return _read_u64(session, value)
    return value


_KNOWN_REG_NAMES: frozenset[str] = frozenset(
    {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "rflags",
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip",
        *(f"r{i}" for i in range(8, 16)),
        *(f"r{i}d" for i in range(8, 16)),
        *(f"x{i}" for i in range(31)),
        *(f"w{i}" for i in range(31)),
        "sp", "pc", "lr", "fp",
    }
)


def _maybe_pre_resolve_expr(session: Any, expr: Any, resolved: dict[str, int]) -> None:
    """Pre-resolve any symbol references inside an expression while still at the shell prompt."""
    if not isinstance(expr, str):
        return
    inner = expr.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1].strip()
    if not inner or inner.startswith(("0x", "0X")) or inner.isdigit():
        return
    reg_m = _REG_EXPR_RE.match(inner)
    if reg_m and ":" not in inner and reg_m.group(1).lower() in _KNOWN_REG_NAMES:
        # Register or register +/- offset (e.g. rsi, rdi+8, rsp+0x18); evaluate at stop, not as module+off.
        return
    if ":" in inner or _MOD_OFFSET_RE.match(inner):
        resolved[inner] = resolve_kernel_target(session, inner)


def _restore_breakpoints(
    session: Any,
    saved_bps: list[int],
    saved_conds: dict[int, dict[str, Any]],
) -> None:
    try:
        session.bp_clear()
        for addr in saved_bps:
            cond = saved_conds.get(addr) or {}
            kwargs: dict[str, Any] = {}
            if "root" in cond:
                kwargs["root"] = cond["root"]
            if "privilege" in cond:
                kwargs["privilege"] = cond["privilege"]
            session.bp_add(hex(addr), **kwargs)
    except Exception:
        pass


def run_probe_kernel(arguments: dict[str, Any], session: Any) -> dict[str, Any]:
    """Execute a single concrete or symbolic kernel probe in an active system-mode session."""
    if not getattr(session, "_is_system_mode", lambda: False)():
        raise InvalidStateError("probe_kernel requires an active system-mode session (call start_system first)")

    trigger_cmd = str(arguments.get("trigger_command") or "").strip()
    if not trigger_cmd:
        raise ValueError("trigger_command is required")

    raw_targets = arguments.get("target_addresses")
    if raw_targets is None:
        raw_targets = []
    if not isinstance(raw_targets, list):
        raise ValueError("target_addresses must be a list")
    raw_avoids = arguments.get("avoid_addresses") or []
    if not isinstance(raw_avoids, list):
        raise ValueError("avoid_addresses must be a list")

    input_hex = arguments.get("input_hex")
    if isinstance(input_hex, str):
        cleaned_hex = "".join(input_hex.split())
        if cleaned_hex.startswith(("0x", "0X")):
            cleaned_hex = cleaned_hex[2:]
        trigger_cmd = trigger_cmd.replace("{input_hex}", cleaned_hex)

    snapshot_id = arguments.get("snapshot_id")
    symbolize_at = arguments.get("symbolize_at")
    symbolize_buffer = arguments.get("symbolize_buffer")
    symbolize_length = arguments.get("symbolize_length")
    symbolize_register = arguments.get("symbolize_register")
    privilege = arguments.get("privilege", 0)
    completion_marker = str(arguments.get("completion_marker") or "/ # ")
    timeout = min(_MAX_TIMEOUT, max(0.5, float(arguments.get("timeout", _DEFAULT_TIMEOUT))))
    constraint_limit = min(_MAX_CONSTRAINT_LIMIT, max(1, int(arguments.get("constraint_limit", _DEFAULT_CONSTRAINT_LIMIT))))
    include_registers = bool(arguments.get("include_registers", False))
    include_backtrace = bool(arguments.get("include_backtrace", False))
    disassemble_count = min(64, max(0, int(arguments.get("disassemble_count", 0))))

    if symbolize_buffer is not None and symbolize_length is None:
        raise ValueError("symbolize_length is required when symbolize_buffer is set")
    if (symbolize_buffer is not None or symbolize_register is not None) and not symbolize_at:
        raise ValueError("symbolize_at is required when symbolize_buffer or symbolize_register is set")

    t0 = time.monotonic()

    # 1. Optional snapshot restore
    if isinstance(snapshot_id, str) and snapshot_id.strip():
        session.restore_snapshot(snapshot_id.strip())

    # 2. Resolve all target/entry/avoid/symbol expressions while at the shell prompt
    resolved_targets: dict[str, str] = {}
    pre_resolved_exprs: dict[str, int] = {}

    target_addrs: list[int] = []
    for spec in raw_targets:
        addr = resolve_kernel_target(session, str(spec))
        resolved_targets[str(spec)] = hex(addr)
        target_addrs.append(addr)

    avoid_addrs: list[int] = []
    for spec in raw_avoids:
        addr = resolve_kernel_target(session, str(spec))
        resolved_targets[str(spec)] = hex(addr)
        avoid_addrs.append(addr)

    entry_addr: int | None = None
    if isinstance(symbolize_at, str) and symbolize_at.strip():
        entry_addr = resolve_kernel_target(session, symbolize_at.strip())
        resolved_targets[symbolize_at.strip()] = hex(entry_addr)
        _maybe_pre_resolve_expr(session, symbolize_buffer, pre_resolved_exprs)
        _maybe_pre_resolve_expr(session, symbolize_length, pre_resolved_exprs)

    target_set = set(target_addrs)
    avoid_set = set(avoid_addrs)
    mode = "directed" if target_addrs else "coverage"
    corpus: list[dict[str, Any]] = []

    saved_bps = list(getattr(session, "breakpoints", []))
    saved_conds = dict(getattr(session, "breakpoint_conditions", {}))
    bp_kwargs: dict[str, Any] = {}
    if privilege is not None:
        bp_kwargs["privilege"] = int(privilege)

    symbolized_info: dict[str, Any] | None = None
    stdout_parts: list[str] = []
    stop_reason = "unknown"
    matched = False
    matched_address: str | None = None
    final_pc: int | None = None

    try:
        # 3. Arm breakpoints
        session.bp_clear()
        if entry_addr is not None:
            session.bp_add(hex(entry_addr), **bp_kwargs)
        for addr in target_addrs + avoid_addrs:
            if addr != entry_addr:
                session.bp_add(hex(addr), **bp_kwargs)

        # 4. Trigger execution via serial console
        cursor = session._stream_cursor("stdout")
        session.write_stdin(trigger_cmd + "\n", symbolic=False)

        # 5. Optional entry leg -> symbolize -> continue to goal
        if entry_addr is not None:
            leg1 = _unwrap_result(
                session.advance(
                    mode="continue",
                    timeout=timeout,
                    wait_for=completion_marker,
                    stdout_cursor=cursor,
                )
            )
            cursor = int(leg1.get("cursor", cursor))
            if leg1.get("stdout"):
                stdout_parts.append(str(leg1["stdout"]))
            pc1 = _parse_hex_or_int(leg1["pc"]) if isinstance(leg1.get("pc"), str) else None
            if leg1.get("stop_reason") != "breakpoint" or pc1 != entry_addr:
                final_pc = pc1
                if pc1 is not None and pc1 in target_set:
                    matched = True
                    matched_address = hex(pc1)
                    stop_reason = "target"
                elif pc1 is not None and pc1 in avoid_set:
                    stop_reason = "avoid"
                elif leg1.get("matched"):
                    stop_reason = "entry_missed"
                else:
                    stop_reason = str(leg1.get("stop_reason") or "entry_missed")
            else:
                symbolized_info = {}
                if symbolize_buffer is not None:
                    buf_addr = _evaluate_value_expr(session, symbolize_buffer, resolved_symbols=pre_resolved_exprs)
                    buf_len = _evaluate_value_expr(session, symbolize_length, resolved_symbols=pre_resolved_exprs)
                    if buf_len <= 0 or buf_len > _MAX_SYMBOLIZE_LENGTH:
                        raise InvalidStateError(
                            f"symbolize_length evaluated to {buf_len}, expected 1..{_MAX_SYMBOLIZE_LENGTH}"
                        )
                    session.symbolize_memory(hex(buf_addr), buf_len, name="input")
                    symbolized_info["address"] = hex(buf_addr)
                    symbolized_info["size"] = buf_len
                if isinstance(symbolize_register, str) and symbolize_register.strip():
                    reg_name = symbolize_register.strip()
                    session.symbolize_register(reg_name, name=f"reg_{reg_name}")
                    symbolized_info["register"] = reg_name

                # Disarm entry breakpoint (unless it is also a goal) so recursive calls don't re-trap
                if entry_addr not in target_set and entry_addr not in avoid_set:
                    session.bp_del(hex(entry_addr))

                leg2 = _unwrap_result(
                    session.advance(
                        mode="continue",
                        timeout=timeout,
                        wait_for=completion_marker,
                        stdout_cursor=cursor,
                    )
                )
                cursor = int(leg2.get("cursor", cursor))
                if leg2.get("stdout"):
                    stdout_parts.append(str(leg2["stdout"]))
                final_pc = _parse_hex_or_int(leg2["pc"]) if isinstance(leg2.get("pc"), str) else None
                if final_pc is not None and final_pc in target_set:
                    matched = True
                    matched_address = hex(final_pc)
                    stop_reason = "target"
                elif final_pc is not None and final_pc in avoid_set:
                    stop_reason = "avoid"
                elif leg2.get("matched"):
                    stop_reason = "completed"
                else:
                    stop_reason = str(leg2.get("stop_reason") or "timeout")
        else:
            leg = _unwrap_result(
                session.advance(
                    mode="continue",
                    timeout=timeout,
                    wait_for=completion_marker,
                    stdout_cursor=cursor,
                )
            )
            cursor = int(leg.get("cursor", cursor))
            if leg.get("stdout"):
                stdout_parts.append(str(leg["stdout"]))
            final_pc = _parse_hex_or_int(leg["pc"]) if isinstance(leg.get("pc"), str) else None
            if final_pc is not None and final_pc in target_set:
                matched = True
                matched_address = hex(final_pc)
                stop_reason = "target"
            elif final_pc is not None and final_pc in avoid_set:
                stop_reason = "avoid"
            elif leg.get("matched"):
                stop_reason = "completed"
            else:
                stop_reason = str(leg.get("stop_reason") or "timeout")

        # 6. Collect diagnostics while still paused at the stop
        payload: dict[str, Any] = {
            "matched": matched,
            "matched_address": matched_address,
            "stop_reason": stop_reason,
            "pc": hex(final_pc) if final_pc is not None else None,
            "resolved_targets": resolved_targets,
            "stdout": "".join(stdout_parts)[-8192:],
            "elapsed_s": round(time.monotonic() - t0, 3),
        }
        if symbolized_info is not None:
            payload["symbolized"] = symbolized_info
            try:
                pcs = _unwrap_result(session.recent_path_constraints(limit=constraint_limit))
                entries = pcs.get("constraints") or pcs.get("entries") or []
                payload["constraint_count"] = len(entries)
                payload["constraints"] = entries
            except Exception as exc:  # noqa: BLE001
                payload["constraint_error"] = str(exc)

        if include_registers:
            regs_res = _unwrap_result(session.get_registers())
            regs = dict(regs_res.get("registers", regs_res))
            try:
                priv_res = _unwrap_result(session.get_registers(["cpl", "cr3", "el", "ttbr0_el1"]))
                priv = priv_res.get("registers", priv_res)
                if isinstance(priv, dict):
                    regs.update(priv)
            except Exception:  # noqa: BLE001
                pass
            payload["registers"] = regs

        if include_backtrace:
            bt_res = _unwrap_result(session.backtrace(max_frames=16))
            payload["backtrace"] = bt_res.get("frames", [])

        if disassemble_count > 0 and final_pc is not None:
            dis_res = _unwrap_result(session.disassemble(hex(final_pc), count=disassemble_count))
            payload["disassembly"] = dis_res.get("instructions", dis_res)

        if not matched:
            if stop_reason == "timeout":
                if symbolize_at and symbolized_info is None:
                    payload["hint"] = (
                        f"Timed out before hitting symbolize_at ({symbolize_at}); verify trigger_command "
                        "invokes that address and the VM is at the shell prompt."
                    )
                else:
                    payload["hint"] = (
                        f"Timed out before hitting target or completion_marker ({completion_marker!r}); "
                        "increase timeout, check completion_marker, or inspect pc/backtrace."
                    )
            elif stop_reason in {"completed", "entry_missed"}:
                if symbolize_at and symbolized_info is None:
                    payload["hint"] = (
                        f"Command completed without hitting symbolize_at ({symbolize_at}); verify "
                        "trigger_command reaches that address or check privilege filter."
                    )
                elif symbolized_info is not None:
                    n_con = int(payload.get("constraint_count") or 0)
                    if n_con == 0:
                        payload["hint"] = (
                            f"Input was symbolized at {symbolized_info.get('address')}, but 0 path "
                            "constraints were recorded; verify symbolize_buffer/symbolize_length point "
                            "to the kernel input bytes read by the target."
                        )
                    else:
                        payload["hint"] = (
                            f"Recorded {n_con} symbolic constraints without reaching target; run "
                            "kernel_concolic_search with the same trigger_command/symbolize_* parameters "
                            "or solve_path_constraint on a recorded label."
                        )
                else:
                    payload["hint"] = (
                        "Target not reached on this concrete input; re-run with symbolize_at + "
                        "symbolize_buffer (+ symbolize_length) or launch kernel_concolic_search."
                    )
            elif stop_reason == "avoid" and final_pc is not None:
                payload["hint"] = (
                    f"Hit avoid breakpoint at {hex(final_pc)}; try a different seed or adjust avoid_addresses."
                )

        return payload
    finally:
        _restore_breakpoints(session, saved_bps, saved_conds)


def _build_kernel_seed(arguments: dict[str, Any]) -> bytes:
    input_length = min(_MAX_INPUT_LENGTH, max(1, int(arguments.get("input_length", _DEFAULT_INPUT_LENGTH))))
    fill_byte = max(0, min(255, int(arguments.get("fill_byte", 0))))
    prefix = b""
    seed_hex = arguments.get("seed_hex")
    seed_utf8 = arguments.get("seed_utf8")
    if isinstance(seed_hex, str) and seed_hex.strip():
        cleaned = "".join(seed_hex.split())
        if cleaned.startswith(("0x", "0X")):
            cleaned = cleaned[2:]
        prefix = bytes.fromhex(cleaned)
    elif isinstance(seed_utf8, str) and seed_utf8:
        prefix = seed_utf8.encode("utf-8")
    if len(prefix) >= input_length:
        return prefix[:input_length]
    return prefix + bytes([fill_byte]) * (input_length - len(prefix))


def _infer_focus_module(
    focus_module: str | None,
    raw_targets: list[Any],
    symbolize_at: str,
) -> str | None:
    if isinstance(focus_module, str) and focus_module.strip():
        return focus_module.strip()
    for spec in (*raw_targets, symbolize_at):
        text = str(spec).strip()
        m = _MOD_OFFSET_RE.match(text)
        if m:
            return m.group(1)
        if ":" in text and not text.startswith(("0x", "0X")):
            return text.split(":", 1)[0].strip()
    return None


def _infer_focus_range(
    session: Any,
    focus_module: str | None,
    raw_targets: list[Any],
    symbolize_at: str,
) -> tuple[int, int] | None:
    mod_name = _infer_focus_module(focus_module, raw_targets, symbolize_at)
    if not mod_name:
        return None
    try:
        info = session._resolve_module(mod_name)
        base = int(info["load_base"])
        size = int(info.get("size") or 0)
        if base > 0 and size > 0:
            return (base, base + size)
        if base > 0:
            return (base, base + 0x100000)
    except Exception:  # noqa: BLE001
        return None
    return None


def _rizin_text_vaddr(elf_path: str) -> int | None:
    rz = find_rizin_binary()
    if not rz:
        return None
    try:
        proc = subprocess.run(
            [rz, "-2", "-q", "-c", "iSj", elf_path],
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        secs = json.loads(proc.stdout)
        if isinstance(secs, list):
            for sec in secs:
                if isinstance(sec, dict) and sec.get("name") == ".text" and isinstance(sec.get("vaddr"), int):
                    return int(sec["vaddr"])
    except Exception:  # noqa: BLE001
        return None
    return None


def _load_kernel_cfg_guidance(
    session: Any,
    *,
    focus_module: str | None,
    raw_targets: list[Any],
    symbolize_at: str,
    target_addrs: list[int],
) -> dict[str, Any] | None:
    """Build/load a persistent Rizin CFG for the target .ko or vmlinux and compute goal distances."""
    ks = getattr(session, "_kernel_symbols", None)
    if ks is None:
        return None
    mod_name = _infer_focus_module(focus_module, raw_targets, symbolize_at)
    elf_path: str | None = None
    cfg_delta: int | None = None

    if mod_name:
        mod_path = getattr(ks, "module_paths", {}).get(mod_name)
        if isinstance(mod_path, str) and Path(mod_path).is_file():
            try:
                mod_info = session._resolve_module(mod_name)
                live_base = int(mod_info["load_base"])
                rz_text = _rizin_text_vaddr(mod_path)
                if live_base > 0 and rz_text is not None:
                    elf_path = mod_path
                    cfg_delta = rz_text - live_base
            except Exception:  # noqa: BLE001
                pass
    if elf_path is None:
        vmlinux = getattr(ks, "vmlinux_path", None)
        if isinstance(vmlinux, str) and Path(vmlinux).is_file():
            elf_path = vmlinux
            cfg_delta = -int(getattr(ks, "kaslr_slide", 0) or 0)

    if elf_path is None or cfg_delta is None:
        return None

    try:
        cfg = PersistentBinaryCFG.load_or_build(elf_path)
        if cfg is None:
            return None
        goal_cfg_addrs = [addr + cfg_delta for addr in target_addrs]
        if goal_cfg_addrs:
            fn_list, dist_map, max_dist, edge_dist = cfg.compute_distance_map(goal_cfg_addrs)
        else:
            fn_list, dist_map, max_dist, edge_dist = [], {}, 0, {}
    except Exception:  # noqa: BLE001
        return None
    if goal_cfg_addrs and not dist_map and not edge_dist:
        return None
    return {
        "cfg": cfg,
        "goal_cfg_addrs": goal_cfg_addrs,
        "elf_path": elf_path,
        "delta": cfg_delta,
        "fn_list": fn_list,
        "dist_map": dist_map,
        "edge_dist": edge_dist,
        "inf": max(max_dist + 1000, 100000),
    }


def _merge_kernel_indirect_edges(
    session: Any,
    guidance: dict[str, Any] | None,
    focus_range: tuple[int, int] | None,
) -> int:
    if guidance is None:
        return 0
    getter = getattr(session, "get_indirect_edges", None)
    if not callable(getter):
        return 0
    try:
        res = _unwrap_result(getter())
        raw_edges = res.get("edges") or []
    except Exception:  # noqa: BLE001
        return 0
    if not raw_edges:
        return 0
    delta = int(guidance["delta"])
    relocated: list[dict[str, Any]] = []
    for edge in raw_edges:
        if not isinstance(edge, dict):
            continue
        try:
            src = int(str(edge["from"]), 0)
            dst = int(str(edge["to"]), 0)
        except Exception:  # noqa: BLE001
            continue
        if focus_range is not None and not (focus_range[0] <= src < focus_range[1]):
            continue
        relocated.append({"from": hex(src + delta), "to": hex(dst + delta), "kind": edge.get("kind", "icall")})
    if not relocated:
        return 0
    try:
        added = int(guidance["cfg"].merge_indirect_edges(relocated))
        if added > 0 and guidance["goal_cfg_addrs"]:
            fn_list, dist_map, max_dist, edge_dist = guidance["cfg"].compute_distance_map(guidance["goal_cfg_addrs"])
            guidance["fn_list"] = fn_list
            guidance["dist_map"] = dist_map
            guidance["edge_dist"] = edge_dist
            guidance["inf"] = max(max_dist + 1000, 100000)
        return added
    except Exception:  # noqa: BLE001
        return 0


def _cfg_branch_distance(guidance: dict[str, Any] | None, pc_int: int, desired_taken: bool) -> int | None:
    if guidance is None:
        return None
    cfg_pc = pc_int + int(guidance["delta"])
    ed = guidance["edge_dist"].get((cfg_pc, desired_taken))
    if ed is not None:
        return int(ed)
    fn_list: list[int] = guidance["fn_list"]
    if not fn_list:
        return None
    idx = bisect.bisect_right(fn_list, cfg_pc) - 1
    if idx < 0:
        return None
    fn_d = guidance["dist_map"].get(fn_list[idx])
    return int(fn_d) * 100 if fn_d is not None else None


def _apply_assignments(base: bytes, assignments: list[dict[str, Any]], base_offset: int) -> tuple[bytes, dict[int, int]]:
    mut = bytearray(base)
    patch: dict[int, int] = {}
    n = len(mut)
    for item in assignments:
        if not isinstance(item, dict):
            continue
        raw_off = item.get("offset")
        raw_val = item.get("value")
        if raw_off is None or raw_val is None:
            continue
        rel = _parse_hex_or_int(raw_off) - base_offset
        if 0 <= rel < n:
            val = _parse_hex_or_int(raw_val) & 0xFF
            mut[rel] = val
            patch[rel] = val
    return bytes(mut), patch


def _drain_to_marker(session: Any, marker: str, cursor: int, timeout: float) -> int:
    """When paused mid-syscall without snapshot restore, continue back to the shell prompt."""
    session.bp_clear()
    res = _unwrap_result(
        session.advance(
            mode="continue",
            timeout=timeout,
            wait_for=marker,
            stdout_cursor=cursor,
        )
    )
    return int(res.get("cursor", cursor))


def run_kernel_concolic_search(arguments: dict[str, Any], session: Any) -> dict[str, Any]:
    """Bounded concolic SMT search over a booted system-mode Linux VM."""
    if not getattr(session, "_is_system_mode", lambda: False)():
        raise InvalidStateError(
            "kernel_concolic_search requires an active system-mode session (call start_system first)"
        )

    trigger_template = str(arguments.get("trigger_command") or "").strip()
    if not trigger_template:
        raise ValueError("trigger_command is required")
    if "{input_hex}" not in trigger_template:
        raise ValueError("trigger_command must include '{input_hex}' placeholder")

    raw_targets = arguments.get("target_addresses")
    if raw_targets is None:
        raw_targets = []
    if not isinstance(raw_targets, list):
        raise ValueError("target_addresses must be a list")
    raw_avoids = arguments.get("avoid_addresses") or []
    if not isinstance(raw_avoids, list):
        raise ValueError("avoid_addresses must be a list")

    symbolize_at = str(arguments.get("symbolize_at") or "").strip()
    symbolize_buffer = str(arguments.get("symbolize_buffer") or "").strip() or None
    symbolize_length = arguments.get("symbolize_length")
    symbolize_register = str(arguments.get("symbolize_register") or "").strip() or None
    if not symbolize_at or (not symbolize_buffer and not symbolize_register):
        raise ValueError("symbolize_at and either symbolize_buffer or symbolize_register are required")

    snapshot_id = arguments.get("snapshot_id")
    use_snapshot = isinstance(snapshot_id, str) and bool(snapshot_id.strip())
    snapshot_name = snapshot_id.strip() if use_snapshot else None
    focus_module = arguments.get("focus_module")
    privilege = arguments.get("privilege", 0)
    completion_marker = str(arguments.get("completion_marker") or "/ # ")
    max_iterations = min(_MAX_ITERATIONS_CAP, max(1, int(arguments.get("max_iterations", _DEFAULT_MAX_ITERATIONS))))
    max_solves = min(_MAX_SOLVES_CAP, max(1, int(arguments.get("max_solves", _DEFAULT_MAX_SOLVES))))
    max_flips_per_run = min(
        _MAX_FLIPS_PER_RUN_CAP, max(1, int(arguments.get("max_flips_per_run", _DEFAULT_MAX_FLIPS_PER_RUN)))
    )
    constraint_limit = min(
        _MAX_CONSTRAINT_LIMIT, max(1, int(arguments.get("constraint_limit", _DEFAULT_CONSTRAINT_LIMIT)))
    )
    step_timeout = min(_MAX_TIMEOUT, max(0.5, float(arguments.get("step_timeout", _DEFAULT_TIMEOUT))))
    time_budget_s = min(_MAX_TIME_BUDGET_S, max(1.0, float(arguments.get("time_budget_s", _DEFAULT_TIME_BUDGET_S))))

    t0 = time.monotonic()
    seed = _build_kernel_seed(arguments)

    if use_snapshot and snapshot_name:
        session.restore_snapshot(snapshot_name)

    # Pre-resolve all symbolic targets once while at the shell prompt
    resolved_targets: dict[str, str] = {}
    pre_resolved_exprs: dict[str, int] = {}

    target_addrs: list[int] = []
    for spec in raw_targets:
        addr = resolve_kernel_target(session, str(spec))
        resolved_targets[str(spec)] = hex(addr)
        target_addrs.append(addr)

    avoid_addrs: list[int] = []
    for spec in raw_avoids:
        addr = resolve_kernel_target(session, str(spec))
        resolved_targets[str(spec)] = hex(addr)
        avoid_addrs.append(addr)

    entry_addr = resolve_kernel_target(session, symbolize_at)
    resolved_targets[symbolize_at] = hex(entry_addr)
    _maybe_pre_resolve_expr(session, symbolize_buffer, pre_resolved_exprs)
    if symbolize_length is not None:
        _maybe_pre_resolve_expr(session, symbolize_length, pre_resolved_exprs)

    focus_range = _infer_focus_range(session, focus_module, raw_targets, symbolize_at)
    cfg_guidance = _load_kernel_cfg_guidance(
        session,
        focus_module=focus_module,
        raw_targets=raw_targets,
        symbolize_at=symbolize_at,
        target_addrs=target_addrs,
    )
    cfg_inf = int(cfg_guidance["inf"]) if cfg_guidance else 100000
    best_cfg_dist: int | None = None

    target_set = set(target_addrs)
    avoid_set = set(avoid_addrs)
    mode = "directed" if target_addrs else "coverage"
    corpus: list[dict[str, Any]] = []

    saved_bps = list(getattr(session, "breakpoints", []))
    saved_conds = dict(getattr(session, "breakpoint_conditions", {}))
    bp_kwargs: dict[str, Any] = {}
    if privilege is not None:
        bp_kwargs["privilege"] = int(privilege)

    frontier: list[tuple[int, int, int, int, bytes]] = []
    seq = 0
    heapq.heappush(frontier, (cfg_inf, 0, 0, seq, seed))
    seen_inputs: set[bytes] = {seed}
    seen_edges: set[tuple[str, bool]] = set()
    attempted_flips: set[tuple[str, bool, str]] = set()
    unsat_pc_counts: dict[str, int] = {}

    iterations = 0
    solves = 0
    sat_solves = 0
    unsat_solves = 0
    solve_errors = 0
    dynamic_icalls_added = 0
    last_solve_error: str | None = None
    best_input = seed
    best_depth = -1
    stop_reason = "frontier_exhausted"
    deadline = time.monotonic() + time_budget_s

    try:
        while frontier and iterations < max_iterations and solves < max_solves:
            if time.monotonic() >= deadline:
                stop_reason = "time_budget"
                break

            _, _, depth, _, candidate = heapq.heappop(frontier)
            iterations += 1

            if use_snapshot and snapshot_name and iterations > 1:
                session.restore_snapshot(snapshot_name)

            # Snapshot constraint count before this iteration
            before_resp = _unwrap_result(session.recent_path_constraints(limit=1))
            before_total = int(before_resp.get("total", before_resp.get("count", 0)) or 0)

            # Arm entry + goal + avoid breakpoints
            session.bp_clear()
            session.bp_add(hex(entry_addr), **bp_kwargs)
            for addr in target_addrs + avoid_addrs:
                if addr != entry_addr:
                    session.bp_add(hex(addr), **bp_kwargs)

            cursor = session._stream_cursor("stdout")
            trigger_cmd = trigger_template.replace("{input_hex}", candidate.hex())
            session.write_stdin(trigger_cmd + "\n", symbolic=False)

            leg1 = _unwrap_result(
                session.advance(
                    mode="continue",
                    timeout=step_timeout,
                    wait_for=completion_marker,
                    stdout_cursor=cursor,
                )
            )
            cursor = int(leg1.get("cursor", cursor))
            pc1 = _parse_hex_or_int(leg1["pc"]) if isinstance(leg1.get("pc"), str) else None

            if pc1 is not None and pc1 in target_set:
                return {
                    "mode": mode,
                    "reached": True,
                    "matched_address": hex(pc1),
                    "input_hex": candidate.hex(),
                    "resolved_targets": resolved_targets,
                    "stop_reason": "target_reached",
                    "stats": {
                        "iterations": iterations,
                        "solves": solves,
                        "sat_solves": sat_solves,
                        "unsat_solves": unsat_solves,
                        "solve_errors": solve_errors,
                        "unique_edges": len(seen_edges),
                        "cfg_guided": cfg_guidance is not None,
                        "best_cfg_dist": best_cfg_dist,
                        "dynamic_icalls_added": dynamic_icalls_added,
                        "elapsed_s": round(time.monotonic() - t0, 3),
                    },
                }

            if leg1.get("stop_reason") != "breakpoint" or pc1 != entry_addr:
                if not use_snapshot and not leg1.get("matched"):
                    _drain_to_marker(session, completion_marker, cursor, step_timeout)
                continue

            # Symbolize kernel input buffer or register at entry_addr
            if symbolize_buffer is not None:
                buf_addr = _evaluate_value_expr(session, symbolize_buffer, resolved_symbols=pre_resolved_exprs)
                buf_len = (
                    _evaluate_value_expr(session, symbolize_length, resolved_symbols=pre_resolved_exprs)
                    if symbolize_length is not None
                    else len(candidate)
                )
                if buf_len <= 0 or buf_len > _MAX_SYMBOLIZE_LENGTH:
                    raise InvalidStateError(
                        f"symbolize_length evaluated to {buf_len}, expected 1..{_MAX_SYMBOLIZE_LENGTH}"
                    )
                sym_res = _unwrap_result(session.symbolize_memory(hex(buf_addr), buf_len, name="input"))
                base_offset = int(sym_res.get("base_offset", 0) or 0)
            else:
                assert symbolize_register is not None
                sym_res = _unwrap_result(session.symbolize_register(symbolize_register, name=f"reg_{symbolize_register}"))
                base_offset = int(sym_res.get("base_offset", 0) or 0)

            if entry_addr not in target_set and entry_addr not in avoid_set:
                session.bp_del(hex(entry_addr))

            leg2 = _unwrap_result(
                session.advance(
                    mode="continue",
                    timeout=step_timeout,
                    wait_for=completion_marker,
                    stdout_cursor=cursor,
                )
            )
            cursor = int(leg2.get("cursor", cursor))
            final_pc = _parse_hex_or_int(leg2["pc"]) if isinstance(leg2.get("pc"), str) else None

            if final_pc is not None and final_pc in target_set:
                return {
                    "mode": mode,
                    "reached": True,
                    "matched_address": hex(final_pc),
                    "input_hex": candidate.hex(),
                    "resolved_targets": resolved_targets,
                    "stop_reason": "target_reached",
                    "stats": {
                        "iterations": iterations,
                        "solves": solves,
                        "sat_solves": sat_solves,
                        "unsat_solves": unsat_solves,
                        "solve_errors": solve_errors,
                        "unique_edges": len(seen_edges),
                        "cfg_guided": cfg_guidance is not None,
                        "best_cfg_dist": best_cfg_dist,
                        "dynamic_icalls_added": dynamic_icalls_added,
                        "elapsed_s": round(time.monotonic() - t0, 3),
                    },
                }

            # Collect ONLY the new path constraints from this iteration
            after_resp = _unwrap_result(session.recent_path_constraints(limit=constraint_limit))
            raw_entries = list(after_resp.get("constraints") or after_resp.get("entries") or [])
            after_total = int(after_resp.get("total", len(raw_entries)) or 0)
            delta = max(0, after_total - before_total)
            iter_entries = list(reversed(raw_entries[: min(delta, len(raw_entries))]))

            new_edges = 0
            for entry in iter_entries:
                pc_str = str(entry.get("pc", "")).lower()
                taken = bool(entry.get("taken", False))
                edge = (pc_str, taken)
                if edge not in seen_edges:
                    seen_edges.add(edge)
                    new_edges += 1

            if new_edges > 0 and len(corpus) < 64:
                corpus.append(
                    {
                        "input_hex": candidate.hex(),
                        "new_edges": new_edges,
                        "total_edges": len(seen_edges),
                        "iteration": iterations,
                    }
                )

            if len(iter_entries) > best_depth:
                best_depth = len(iter_entries)
                best_input = candidate

            if cfg_guidance is not None:
                dynamic_icalls_added += _merge_kernel_indirect_edges(session, cfg_guidance, focus_range)

            # Select candidate branches to flip (focus module first, newest first)
            focused: list[tuple[int, dict[str, Any]]] = []
            fallback: list[tuple[int, dict[str, Any]]] = []
            for idx in range(len(iter_entries) - 1, -1, -1):
                entry = iter_entries[idx]
                if entry.get("exportable") is False:
                    continue
                pc_str = str(entry.get("pc", "")).lower()
                label = entry.get("label")
                if not pc_str or not label:
                    continue
                taken = bool(entry.get("taken", False))
                ctx_raw = str(entry.get("context") or "").lower()
                ctx_key = f"{ctx_raw}:d{idx}" if ctx_raw else f"d{idx}"
                flip_key = (pc_str, not taken, ctx_key)
                if flip_key in attempted_flips:
                    continue
                if unsat_pc_counts.get(pc_str, 0) >= _UNSAT_PC_CIRCUIT_BREAKER:
                    continue
                if focus_range is not None:
                    try:
                        pc_int = int(pc_str, 0)
                        if focus_range[0] <= pc_int < focus_range[1]:
                            focused.append((idx, entry))
                            continue
                    except ValueError:
                        pass
                fallback.append((idx, entry))

            candidates_to_flip = focused if focused else fallback
            if cfg_guidance is not None and candidates_to_flip:
                def _flip_sort_key(pair: tuple[int, dict[str, Any]]) -> tuple[int, int]:
                    b_idx, b_entry = pair
                    try:
                        pc_i = int(str(b_entry["pc"]), 0)
                        d = _cfg_branch_distance(cfg_guidance, pc_i, not bool(b_entry.get("taken", False)))
                    except Exception:  # noqa: BLE001
                        d = None
                    return (d if d is not None else cfg_inf, -b_idx)

                candidates_to_flip = sorted(candidates_to_flip, key=_flip_sort_key)

            added_this_run = 0
            attempts_this_run = 0
            max_attempts_this_run = max(16, max_flips_per_run * 6)
            merged_patch: dict[int, int] = {}
            merged_count = 0
            best_merged_cfg = cfg_inf

            for flip_idx, (idx, entry) in enumerate(candidates_to_flip):
                if (
                    added_this_run >= max_flips_per_run
                    or attempts_this_run >= max_attempts_this_run
                    or solves >= max_solves
                    or time.monotonic() >= deadline
                ):
                    break
                pc_str = str(entry["pc"]).lower()
                taken = bool(entry.get("taken", False))
                ctx_raw = str(entry.get("context") or "").lower()
                ctx_key = f"{ctx_raw}:d{idx}" if ctx_raw else f"d{idx}"
                flip_key = (pc_str, not taken, ctx_key)
                attempted_flips.add(flip_key)
                attempts_this_run += 1
                solves += 1
                try:
                    solve_res = _unwrap_result(session.solve_path_constraint(str(entry["label"]), negate=True))
                except Exception as exc:  # noqa: BLE001
                    solve_errors += 1
                    last_solve_error = str(exc)
                    continue

                status = str(solve_res.get("status", "")).lower()
                if status == "sat":
                    sat_solves += 1
                    assignments = solve_res.get("assignments") or []
                    new_bytes, patch = _apply_assignments(candidate, assignments, base_offset)
                    if patch and new_bytes not in seen_inputs:
                        seen_inputs.add(new_bytes)
                        added_this_run += 1
                        seq += 1
                        edge_cfg = cfg_inf
                        if cfg_guidance is not None:
                            try:
                                d = _cfg_branch_distance(cfg_guidance, int(pc_str, 0), not taken)
                                if d is not None:
                                    edge_cfg = d
                                    if best_cfg_dist is None or d < best_cfg_dist:
                                        best_cfg_dist = d
                            except ValueError:
                                pass
                        # Prioritize smallest CFG distance to goal, then deepest/newest branch + trace depth.
                        score = len(iter_entries) + new_edges + (2 if flip_idx == 0 else 0)
                        heapq.heappush(frontier, (edge_cfg, -score, -(depth + 1), seq, new_bytes))
                        # Accumulate disjoint patches for parallel merging
                        if not (set(patch) & set(merged_patch)):
                            merged_patch.update(patch)
                            merged_count += 1
                            if edge_cfg < best_merged_cfg:
                                best_merged_cfg = edge_cfg
                elif status == "unsat":
                    unsat_solves += 1
                    unsat_pc_counts[pc_str] = unsat_pc_counts.get(pc_str, 0) + 1
                else:
                    solve_errors += 1
                    last_solve_error = str(solve_res.get("error") or status or "unknown")

            if merged_count >= 2:
                combined = bytearray(candidate)
                for off, val in merged_patch.items():
                    combined[off] = val
                combined_bytes = bytes(combined)
                if combined_bytes not in seen_inputs:
                    seen_inputs.add(combined_bytes)
                    seq += 1
                    heapq.heappush(
                        frontier,
                        (
                            best_merged_cfg,
                            -(len(iter_entries) + new_edges + merged_count + 2),
                            -(depth + merged_count),
                            seq,
                            combined_bytes,
                        ),
                    )

            # If paused mid-syscall (e.g. avoid bp) without snapshot, drain back to shell prompt
            if not use_snapshot and not leg2.get("matched"):
                _drain_to_marker(session, completion_marker, cursor, step_timeout)

        if iterations >= max_iterations:
            stop_reason = "max_iterations"
        elif solves >= max_solves:
            stop_reason = "max_solves"

        out: dict[str, Any] = {
            "mode": mode,
            "reached": False,
            "best_input_hex": best_input.hex(),
            "resolved_targets": resolved_targets,
            "stop_reason": stop_reason,
            "stats": {
                "iterations": iterations,
                "solves": solves,
                "sat_solves": sat_solves,
                "unsat_solves": unsat_solves,
                "solve_errors": solve_errors,
                "unique_edges": len(seen_edges),
                "corpus_size": len(corpus),
                "cfg_guided": cfg_guidance is not None and bool(target_addrs),
                "best_cfg_dist": best_cfg_dist,
                "dynamic_icalls_added": dynamic_icalls_added,
                "remaining_frontier": len(frontier),
                "elapsed_s": round(time.monotonic() - t0, 3),
            },
        }
        if mode == "coverage":
            out["corpus"] = corpus
        if last_solve_error:
            out["last_solve_error"] = last_solve_error
        if iterations == 0 or not seen_edges:
            out["hint"] = (
                "No symbolic branches were explored; verify symbolize_at is reached by trigger_command "
                "and symbolize_buffer/symbolize_length (or symbolize_register) point to the input."
            )
        elif mode == "directed":
            if stop_reason == "frontier_exhausted":
                out["hint"] = (
                    f"Frontier exhausted after {iterations} iterations ({sat_solves}/{solves} SAT, "
                    f"{len(seen_edges)} edges); try a different seed_hex, larger input_length, or inspect "
                    "best_input_hex with probe_kernel."
                )
            elif stop_reason in {"time_budget", "max_iterations", "max_solves"}:
                out["hint"] = (
                    f"Search stopped due to {stop_reason} ({iterations} iters, {sat_solves}/{solves} SAT, "
                    f"{len(seen_edges)} edges); resume from best_input_hex with a larger time_budget_s/"
                    "max_solves or narrower focus_module."
                )
        return out
    finally:
        _restore_breakpoints(session, saved_bps, saved_conds)

"""ACI tool extensions providing bounded concolic search and symbolic probing over AnalysisSession."""

from __future__ import annotations

from dataclasses import dataclass
import heapq
import re
import time
from typing import Any


_DEFAULT_INPUT_LENGTH = 32
_MAX_INPUT_LENGTH = 4096
_DEFAULT_FILL_BYTE = 0
_DEFAULT_MAX_ITERATIONS = 96
_MAX_ITERATIONS_CAP = 240
_DEFAULT_MAX_SOLVES = 360
_MAX_SOLVES_CAP = 640
_DEFAULT_MAX_FLIPS_PER_RUN = 3
_MAX_FLIPS_PER_RUN_CAP = 8
_DEFAULT_CONSTRAINT_LIMIT = 128
_MAX_CONSTRAINT_LIMIT = 256
_DEFAULT_STEP_TIMEOUT = 5.0
_MAX_STEP_TIMEOUT = 30.0
_DEFAULT_TIME_BUDGET_S = 90.0
_MAX_TIME_BUDGET_S = 180.0
_MAX_EXPR_PREVIEW = 180
_MAX_CONTINUATIONS_PER_INPUT = 16
_PREFIX_SIG_WINDOW = 8
_MAX_CACHED_INPUTS = 32
_UNSAT_PC_CIRCUIT_BREAKER = 6
_NEAR_MODULE_WINDOW = 0x10000000

_SMT_CONSTANT_KEYWORDS = frozenset(
    {
        "true",
        "false",
        "not",
        "and",
        "or",
        "xor",
        "ite",
        "distinct",
        "let",
        "bvadd",
        "bvsub",
        "bvmul",
        "bvudiv",
        "bvsdiv",
        "bvurem",
        "bvsrem",
        "bvand",
        "bvor",
        "bvxor",
        "bvnot",
        "bvneg",
        "bvshl",
        "bvlshr",
        "bvashr",
        "bvult",
        "bvule",
        "bvugt",
        "bvuge",
        "bvslt",
        "bvsle",
        "bvsgt",
        "bvsge",
        "bvcomp",
        "extract",
        "concat",
        "zero_extend",
        "sign_extend",
        "rotate_left",
        "rotate_right",
        "repeat",
        "bool",
        "bitvec",
        "int",
        "real",
        "select",
        "store",
        "as",
        "const",
        "_",
    }
)

_LAST_BEST_INPUTS: dict[tuple[int, str], bytes] = {}


@dataclass(frozen=True)
class _FrontierItem:
    data: bytes
    depth: int
    locked_keys: frozenset[tuple[str, bool, str]] = frozenset()
    start_idx: int = 0
    continuation_count: int = 0


def workflow_tool_specs() -> list[dict[str, Any]]:
    """Return MCP tool specifications for ACI workflow extensions."""
    return [
        {
            "name": "concolic_search",
            "description": (
                "Run a bounded iterative concolic frontier search over AnalysisSession to find "
                "a stdin byte sequence that reaches any target address. Automatically starts/"
                "restarts the target, taints stdin symbolically, advances toward target addresses, "
                "flips newest path constraints with the SMT solver, patches candidate inputs, "
                "and replays until a target address is reached or budget expires. Best used "
                "after a brief look at the binary's input framing (length, newline vs binary), "
                "target addresses, and failure/exit avoid_addresses when symbolic path solving "
                "applies."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to the target executable to analyze.",
                    },
                    "target_addresses": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "description": "Hex addresses representing success/goal locations to reach.",
                    },
                    "avoid_addresses": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Optional hex addresses where execution should stop early and flip "
                            "constraints (e.g., failure/exit blocks)."
                        ),
                    },
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional argv arguments for the target.",
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory for the target.",
                    },
                    "seed_hex": {
                        "type": "string",
                        "description": (
                            "Optional short hex seed prefix. Prefer input_length + fill_byte "
                            "(or use_last_best) instead of writing long hex buffers. If "
                            "input_length is also set and larger, right-pads with fill_byte."
                        ),
                    },
                    "seed_utf8": {
                        "type": "string",
                        "description": (
                            "Optional initial stdin string (UTF-8 encoded). Right-padded with "
                            "fill_byte if input_length is larger."
                        ),
                    },
                    "input_length": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_INPUT_LENGTH,
                        "default": _DEFAULT_INPUT_LENGTH,
                        "description": (
                            "Exact byte length of the stdin buffer. When no seed is given, "
                            "generates input_length bytes filled with fill_byte (default 0x00). "
                            "When combined with seed_hex/seed_utf8/use_last_best, pads or "
                            "truncates to this exact length."
                        ),
                    },
                    "fill_byte": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 255,
                        "default": _DEFAULT_FILL_BYTE,
                        "description": (
                            "Byte value (0-255, default 0 for binary zero) used to fill or "
                            "right-pad the seed buffer."
                        ),
                    },
                    "seed_patches": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "offset": {"type": "integer", "minimum": 0},
                                "value": {"type": "integer", "minimum": 0, "maximum": 255},
                            },
                            "required": ["offset", "value"],
                            "additionalProperties": False,
                        },
                        "description": (
                            "Optional sparse byte overrides applied to the seed buffer at "
                            "specific offsets without writing a full hex buffer."
                        ),
                    },
                    "use_last_best": {
                        "type": "boolean",
                        "default": False,
                        "description": (
                            "If true, resume from the previous concolic_search best/matched "
                            "input for this session and target without resending seed_hex."
                        ),
                    },
                    "append_newline": {
                        "type": "boolean",
                        "default": False,
                        "description": (
                            "If true, terminate the seed buffer with a newline byte (0x0a) "
                            "for line-buffered text readers."
                        ),
                    },
                    "max_iterations": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_ITERATIONS_CAP,
                        "default": _DEFAULT_MAX_ITERATIONS,
                        "description": "Maximum number of target execution replays.",
                    },
                    "max_solves": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_SOLVES_CAP,
                        "default": _DEFAULT_MAX_SOLVES,
                        "description": "Maximum total solve_path_constraint calls.",
                    },
                    "max_flips_per_run": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_FLIPS_PER_RUN_CAP,
                        "default": _DEFAULT_MAX_FLIPS_PER_RUN,
                        "description": "Maximum new candidate inputs to derive per replay.",
                    },
                    "constraint_limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_CONSTRAINT_LIMIT,
                        "default": _DEFAULT_CONSTRAINT_LIMIT,
                        "description": "Maximum newest path constraints to inspect per replay.",
                    },
                    "step_timeout": {
                        "type": "number",
                        "minimum": 0.5,
                        "maximum": _MAX_STEP_TIMEOUT,
                        "default": _DEFAULT_STEP_TIMEOUT,
                        "description": "Per-replay break_at_addresses timeout in seconds.",
                    },
                    "time_budget_s": {
                        "type": "number",
                        "minimum": 1.0,
                        "maximum": _MAX_TIME_BUDGET_S,
                        "default": _DEFAULT_TIME_BUDGET_S,
                        "description": "Total wall-clock budget in seconds for the search.",
                    },
                },
                "required": ["target", "target_addresses"],
                "additionalProperties": False,
            },
        },
        {
            "name": "probe_stdin",
            "description": (
                "Execute a single bounded symbolic (or concrete) probe run: start/restart the "
                "target, write stdin, continue to breakpoints (or exit/timeout), and return the "
                "matched address, session state, newest path constraints, and optional registers "
                "or disassembly in one tool call."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to the target executable to analyze.",
                    },
                    "addresses": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "description": "Hex addresses to break at.",
                    },
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional argv arguments for the target.",
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory for the target.",
                    },
                    "seed_hex": {
                        "type": "string",
                        "description": (
                            "Optional short hex seed prefix. Prefer input_length + fill_byte "
                            "(or use_last_best) instead of writing long hex buffers."
                        ),
                    },
                    "seed_utf8": {
                        "type": "string",
                        "description": (
                            "Optional stdin string (UTF-8 encoded). Right-padded with fill_byte "
                            "if input_length is larger."
                        ),
                    },
                    "input_length": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_INPUT_LENGTH,
                        "default": _DEFAULT_INPUT_LENGTH,
                        "description": (
                            "Exact byte length of the stdin buffer (filled/padded with "
                            "fill_byte, default 0x00)."
                        ),
                    },
                    "fill_byte": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 255,
                        "default": _DEFAULT_FILL_BYTE,
                        "description": "Byte value (0-255, default 0) used to fill or pad stdin.",
                    },
                    "seed_patches": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "offset": {"type": "integer", "minimum": 0},
                                "value": {"type": "integer", "minimum": 0, "maximum": 255},
                            },
                            "required": ["offset", "value"],
                            "additionalProperties": False,
                        },
                        "description": "Optional sparse byte overrides applied to the seed buffer.",
                    },
                    "use_last_best": {
                        "type": "boolean",
                        "default": False,
                        "description": (
                            "If true, probe the previous concolic_search best/matched input "
                            "for this session and target without resending seed_hex."
                        ),
                    },
                    "append_newline": {
                        "type": "boolean",
                        "default": False,
                        "description": "If true, terminate the seed buffer with a newline (0x0a).",
                    },
                    "symbolic": {
                        "type": "boolean",
                        "default": True,
                        "description": "Whether to taint stdin bytes symbolically for SymFit.",
                    },
                    "close_stdin": {
                        "type": "boolean",
                        "default": True,
                        "description": (
                            "If true (default), close the target's stdin pipe after writing the "
                            "seed buffer so programs reading until EOF do not block until timeout."
                        ),
                    },
                    "timeout": {
                        "type": "number",
                        "minimum": 0.5,
                        "maximum": _MAX_STEP_TIMEOUT,
                        "default": _DEFAULT_STEP_TIMEOUT,
                        "description": "break_at_addresses timeout in seconds.",
                    },
                    "constraint_limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_CONSTRAINT_LIMIT,
                        "default": _DEFAULT_CONSTRAINT_LIMIT,
                        "description": "Maximum newest path constraints to return.",
                    },
                    "include_registers": {
                        "type": "boolean",
                        "default": False,
                        "description": "If true, include current register values.",
                    },
                    "disassemble_count": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 64,
                        "default": 0,
                        "description": (
                            "If > 0, disassemble this many instructions at matched_address or "
                            "the current program counter."
                        ),
                    },
                },
                "required": ["target", "addresses"],
                "additionalProperties": False,
            },
        },
    ]


def call_workflow_tool(name: str, arguments: dict[str, Any], session: Any) -> dict[str, Any]:
    """Dispatch an ACI extension tool call against an AnalysisSession."""
    args = arguments if isinstance(arguments, dict) else {}
    if name == "concolic_search":
        return _run_concolic_search(args, session)
    if name == "probe_stdin":
        return _run_probe_stdin(args, session)
    raise KeyError(f"unknown interface extension tool: {name}")


def _unwrap_result(response: Any) -> dict[str, Any]:
    if not isinstance(response, dict):
        return {}
    result = response.get("result")
    if isinstance(result, dict):
        return result
    return response


def _unwrap_state(response: Any) -> dict[str, Any]:
    if not isinstance(response, dict):
        return {}
    state = response.get("state")
    if isinstance(state, dict):
        return state
    return {}


def _parse_int(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError(f"invalid integer value: {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("empty integer string")
        return int(text, 0)
    raise ValueError(f"unsupported integer value: {value!r}")


def _normalize_address(addr: Any) -> tuple[int, str]:
    if isinstance(addr, bool):
        raise ValueError(f"invalid address: {addr!r}")
    if isinstance(addr, int):
        if addr < 0:
            raise ValueError(f"negative address: {addr}")
        return addr, hex(addr)
    if isinstance(addr, str):
        text = addr.strip()
        if not text:
            raise ValueError("empty address string")
        if text.startswith(("0x", "0X")):
            val = int(text, 16)
        else:
            val = int(text, 16)
        if val < 0:
            raise ValueError(f"negative address: {addr!r}")
        return val, hex(val)
    raise ValueError(f"unsupported address type: {type(addr).__name__}")


def _normalize_address_list(
    raw_addresses: Any, *, field_name: str, required: bool
) -> tuple[list[str], set[int]]:
    if raw_addresses is None:
        if required:
            raise ValueError(f"{field_name} is required and must be a non-empty list")
        return [], set()
    if isinstance(raw_addresses, (str, int)) and not isinstance(raw_addresses, bool):
        raw_addresses = [raw_addresses]
    if not isinstance(raw_addresses, list):
        raise ValueError(f"{field_name} must be a list of hex address strings")
    if required and not raw_addresses:
        raise ValueError(f"{field_name} must contain at least one address")
    normalized_strs: list[str] = []
    normalized_ints: set[int] = set()
    for item in raw_addresses:
        val, hex_str = _normalize_address(item)
        if val not in normalized_ints:
            normalized_ints.add(val)
            normalized_strs.append(hex_str)
    return normalized_strs, normalized_ints


def _clamp_int(value: Any, default: int, low: int, high: int) -> int:
    if value is None:
        return default
    parsed = int(value)
    return max(low, min(high, parsed))


def _clamp_float(value: Any, default: float, low: float, high: float) -> float:
    if value is None:
        return default
    parsed = float(value)
    return max(low, min(high, parsed))


def _cache_best_input(session: Any, target: str, data: bytes) -> None:
    if len(_LAST_BEST_INPUTS) >= _MAX_CACHED_INPUTS:
        _LAST_BEST_INPUTS.clear()
    _LAST_BEST_INPUTS[(id(session), target)] = data


def _build_seed_bytes(
    arguments: dict[str, Any], *, session: Any = None, target: str | None = None
) -> bytes:
    fill_byte = _clamp_int(arguments.get("fill_byte"), _DEFAULT_FILL_BYTE, 0, 255)
    raw_input_length = arguments.get("input_length")
    explicit_length = (
        _clamp_int(raw_input_length, _DEFAULT_INPUT_LENGTH, 1, _MAX_INPUT_LENGTH)
        if raw_input_length is not None
        else None
    )
    append_newline = bool(arguments.get("append_newline", False))

    base: bytes | None = None

    if bool(arguments.get("use_last_best", False)):
        if session is None or not target or (id(session), target) not in _LAST_BEST_INPUTS:
            raise ValueError("no previous best input cached for this session and target")
        base = _LAST_BEST_INPUTS[(id(session), target)]

    seed_hex = arguments.get("seed_hex")
    if base is None and seed_hex is not None and str(seed_hex).strip() != "":
        cleaned = re.sub(r"\s+", "", str(seed_hex).strip())
        if cleaned.startswith(("0x", "0X")):
            cleaned = cleaned[2:]
        try:
            data = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(f"invalid seed_hex: {exc}") from exc
        if len(data) > _MAX_INPUT_LENGTH:
            raise ValueError(f"seed_hex exceeds max length {_MAX_INPUT_LENGTH}")
        base = data

    seed_utf8 = arguments.get("seed_utf8")
    if base is None and seed_utf8 is not None:
        data = str(seed_utf8).encode("utf-8")
        if len(data) > _MAX_INPUT_LENGTH:
            raise ValueError(f"seed_utf8 exceeds max length {_MAX_INPUT_LENGTH}")
        base = data

    if base is None:
        length = explicit_length if explicit_length is not None else _DEFAULT_INPUT_LENGTH
        if append_newline and length >= 1:
            base = (bytes([fill_byte]) * (length - 1)) + b"\n"
        else:
            base = bytes([fill_byte]) * length
    else:
        if explicit_length is not None:
            if len(base) < explicit_length:
                base = base + (bytes([fill_byte]) * (explicit_length - len(base)))
            elif len(base) > explicit_length:
                base = base[:explicit_length]
            if append_newline and len(base) >= 1 and not base.endswith(b"\n"):
                base = base[:-1] + b"\n"
        elif append_newline and not base.endswith(b"\n") and len(base) < _MAX_INPUT_LENGTH:
            base = base + b"\n"

    seed_patches = arguments.get("seed_patches")
    if seed_patches is not None:
        base = _apply_assignments(base, seed_patches, fill_byte=fill_byte)

    return base


def _apply_assignments(base: bytes, assignments: Any, *, fill_byte: int = 0) -> bytes:
    if isinstance(assignments, dict):
        items = [{"offset": k, "value": v} for k, v in assignments.items()]
    elif isinstance(assignments, list):
        items = assignments
    else:
        return base
    if not items:
        return base
    buf = bytearray(base)
    pad = bytes([fill_byte & 0xFF])
    for patch in items:
        if not isinstance(patch, dict):
            continue
        if "offset" not in patch or "value" not in patch:
            continue
        try:
            offset = _parse_int(patch["offset"])
            value = _parse_int(patch["value"]) & 0xFF
        except ValueError:
            continue
        if offset < 0 or offset >= _MAX_INPUT_LENGTH:
            continue
        if offset >= len(buf):
            buf.extend(pad * (offset + 1 - len(buf)))
        buf[offset] = value
    return bytes(buf)


def _changed_offsets(base: bytes, candidate: bytes) -> dict[int, int]:
    diffs: dict[int, int] = {}
    base_len = len(base)
    for idx, val in enumerate(candidate):
        if idx >= base_len or base[idx] != val:
            diffs[idx] = val
    return diffs


def _apply_offset_map(base: bytes, patches: dict[int, int]) -> bytes:
    if not patches:
        return base
    buf = bytearray(base)
    for offset, value in patches.items():
        if offset < 0 or offset >= _MAX_INPUT_LENGTH:
            continue
        if offset >= len(buf):
            buf.extend(b"\x00" * (offset + 1 - len(buf)))
        buf[offset] = value & 0xFF
    return bytes(buf)


def _compact_constraint(item: dict[str, Any]) -> dict[str, Any]:
    expr = str(item.get("expression", ""))
    if len(expr) > _MAX_EXPR_PREVIEW:
        expr = expr[: _MAX_EXPR_PREVIEW - 3] + "..."
    return {
        "label": str(item.get("label", "")),
        "pc": str(item.get("pc", "")),
        "taken": bool(item.get("taken", False)),
        "expression": expr,
    }


def _constraint_key(item: dict[str, Any], trace_pos: int) -> tuple[str, bool, str]:
    raw_pc = item.get("pc", "")
    try:
        _, pc_norm = _normalize_address(raw_pc)
    except ValueError:
        pc_norm = str(raw_pc)
    expr = str(item.get("expression", "")).strip()
    if not expr:
        expr = f"pos:{trace_pos}"
    return (pc_norm, bool(item.get("taken", False)), expr)


def _strip_outer_parens(text: str) -> str:
    s = text.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        balanced = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx != len(s) - 1:
                    balanced = False
                    break
        if balanced and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level_sexpr(inner: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in inner:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            buf.append(ch)
        elif ch.isspace() and depth == 0:
            if buf:
                tokens.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    return tokens


def _is_tautology_expression(raw_expr: Any) -> bool:
    if raw_expr is None:
        return False
    text = str(raw_expr).strip()
    if not text or text.endswith("..."):
        return False
    stripped = _strip_outer_parens(text)
    lower = stripped.lower()
    if lower in {
        "true",
        "false",
        "0",
        "1",
        "#b0",
        "#b1",
        "#x0",
        "#x1",
        "0x0",
        "0x1",
        "not true",
        "not false",
        "!true",
        "!false",
    }:
        return True

    # Reflexive SMT-LIB equality/distinctness: (= X X) or (distinct X X)
    parts = _split_top_level_sexpr(stripped)
    if len(parts) == 3 and parts[0].lower() in {"=", "distinct", "bvcomp"}:
        if _strip_outer_parens(parts[1]) == _strip_outer_parens(parts[2]):
            return True

    # Reflexive infix equality/inequality without top-level logical connectives.
    if "&&" not in stripped and "||" not in stripped:
        for op in ("==", "!="):
            if op in stripped:
                lhs, rhs = stripped.split(op, 1)
                if op not in rhs and lhs.strip() and lhs.strip() == rhs.strip():
                    return True

    # Constant-only expression (contains literals/operators but zero symbolic variable identifiers).
    no_hex = re.sub(r"(?:#[xX][0-9a-fA-F]+|#[bB][01]+|0[xX][0-9a-fA-F]+)", " ", stripped)
    identifiers = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", no_hex)
    if all(tok.lower() in _SMT_CONSTANT_KEYWORDS for tok in identifiers):
        # Must have at least one literal or operator so arbitrary punctuation isn't misclassified.
        if re.search(r"[0-9=#!<>]", stripped) or identifiers:
            return True
    return False


def _is_shared_library_pc(pc_int: int | None, ref_addr_ints: set[int]) -> bool:
    if pc_int is None:
        return False
    if ref_addr_ints:
        for ref in ref_addr_ints:
            if abs(pc_int - ref) < _NEAR_MODULE_WINDOW:
                return False
        max_ref = max(ref_addr_ints)
        if pc_int >= 0x7E0000000000 and max_ref < 0x700000000000:
            return True
        if 0xF0000000 <= pc_int <= 0xFFFFFFFF and max_ref < 0x80000000:
            return True
        if pc_int >= 0x100000000 and max_ref < 0x100000000:
            return True
        return False
    return pc_int >= 0x7E0000000000


def _classify_constraints(
    raw_constraints: list[dict[str, Any]],
    ref_addr_ints: set[int],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, int]:
    """Deduplicate by label, filter tautologies, and split into app vs shared-library lists."""
    seen_labels: set[str] = set()
    app_constraints: list[dict[str, Any]] = []
    lib_constraints: list[dict[str, Any]] = []
    dup_labels = 0
    tautologies = 0

    for item in raw_constraints:
        raw_label = item.get("label")
        label_str = str(raw_label).strip() if raw_label is not None else ""
        if label_str:
            if label_str in seen_labels:
                dup_labels += 1
                continue
            seen_labels.add(label_str)

        if _is_tautology_expression(item.get("expression")):
            tautologies += 1
            continue

        pc_int: int | None = None
        try:
            pc_int, _ = _normalize_address(item.get("pc", ""))
        except ValueError:
            pc_int = None

        if _is_shared_library_pc(pc_int, ref_addr_ints):
            lib_constraints.append(item)
        else:
            app_constraints.append(item)

    return app_constraints, lib_constraints, dup_labels, tautologies


def _start_target(
    session: Any,
    target: str,
    args: list[str] | None,
    cwd: str | None,
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    if args is not None:
        kwargs["args"] = [str(a) for a in args]
    if cwd is not None:
        kwargs["cwd"] = str(cwd)
    try:
        return session.start(target, **kwargs)
    except Exception:
        try:
            session.close()
        except Exception:
            pass
        return session.start(target, **kwargs)


def _safe_close_stdin(session: Any) -> None:
    close_fn = getattr(session, "close_stdin", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


def _safe_get_constraints(session: Any, limit: int) -> list[dict[str, Any]]:
    try:
        resp = session.recent_path_constraints(limit=limit)
    except Exception:
        return []
    result = _unwrap_result(resp)
    raw = result.get("constraints")
    if not isinstance(raw, list):
        return []
    return [c for c in raw if isinstance(c, dict)]


def _safe_get_state(session: Any) -> dict[str, Any]:
    try:
        resp = session.get_state()
    except Exception:
        return {}
    result = _unwrap_result(resp)
    if result:
        return result
    return _unwrap_state(resp)


def _extract_pc(matched_address: str | None, state: dict[str, Any]) -> str | None:
    if matched_address:
        return matched_address
    for key in ("pc", "rip", "eip", "address", "stop_address"):
        val = state.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return None


def _run_probe_stdin(arguments: dict[str, Any], session: Any) -> dict[str, Any]:
    target = arguments.get("target")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty string")
    addresses, addr_ints = _normalize_address_list(
        arguments.get("addresses"), field_name="addresses", required=True
    )
    target_args = arguments.get("args")
    cwd = arguments.get("cwd")
    seed_bytes = _build_seed_bytes(arguments, session=session, target=target)
    symbolic = bool(arguments.get("symbolic", True))
    close_stdin = bool(arguments.get("close_stdin", True))
    timeout = _clamp_float(arguments.get("timeout"), _DEFAULT_STEP_TIMEOUT, 0.5, _MAX_STEP_TIMEOUT)
    constraint_limit = _clamp_int(
        arguments.get("constraint_limit"),
        _DEFAULT_CONSTRAINT_LIMIT,
        1,
        _MAX_CONSTRAINT_LIMIT,
    )
    include_registers = bool(arguments.get("include_registers", False))
    disassemble_count = _clamp_int(arguments.get("disassemble_count"), 0, 0, 64)

    _start_target(session, target, target_args, cwd)
    session.write_stdin(seed_bytes, symbolic=symbolic)
    if close_stdin:
        _safe_close_stdin(session)

    matched = False
    matched_address: str | None = None
    stop_reason = "not_matched"
    stop_error: str | None = None
    state: dict[str, Any] = {}

    try:
        brk_resp = session.break_at_addresses(addresses, timeout=timeout)
        brk_res = _unwrap_result(brk_resp)
        state = _unwrap_state(brk_resp)
        matched = bool(brk_res.get("matched", False))
        raw_matched = brk_res.get("matched_address")
        if raw_matched is not None:
            matched_address = str(raw_matched)
        stop_reason = "matched" if matched else "not_matched"
    except Exception as exc:
        stop_reason = type(exc).__name__
        stop_error = str(exc)

    if not state:
        state = _safe_get_state(session)
    raw_constraints = _safe_get_constraints(session, constraint_limit)
    app_constraints, lib_constraints, dup_labels, tautologies = _classify_constraints(
        raw_constraints, addr_ints
    )
    reported_constraints = app_constraints if app_constraints else lib_constraints

    payload: dict[str, Any] = {
        "ok": True,
        "input_hex": seed_bytes.hex(),
        "input_utf8": seed_bytes.decode("utf-8", errors="replace"),
        "input_length": len(seed_bytes),
        "matched": matched,
        "matched_address": matched_address,
        "stop_reason": stop_reason,
        "stop_error": stop_error,
        "state": state,
        "constraint_count": len(reported_constraints),
        "raw_constraint_count": len(raw_constraints),
        "app_constraint_count": len(app_constraints),
        "library_constraint_count": len(lib_constraints),
        "filtered_duplicate_labels": dup_labels,
        "filtered_tautology_constraints": tautologies,
        "constraints": [_compact_constraint(c) for c in reported_constraints],
    }

    if include_registers:
        try:
            payload["registers"] = _unwrap_result(session.get_registers())
        except Exception as exc:
            payload["registers_error"] = f"{type(exc).__name__}: {exc}"

    if disassemble_count > 0:
        pc = _extract_pc(matched_address, state)
        if pc is not None:
            try:
                payload["disassembly"] = _unwrap_result(
                    session.disassemble(pc, count=disassemble_count)
                )
            except Exception as exc:
                payload["disassembly_error"] = f"{type(exc).__name__}: {exc}"

    return payload


def _run_concolic_search(arguments: dict[str, Any], session: Any) -> dict[str, Any]:
    target = arguments.get("target")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty string")

    target_addrs, target_addr_ints = _normalize_address_list(
        arguments.get("target_addresses"), field_name="target_addresses", required=True
    )
    avoid_addrs, avoid_addr_ints = _normalize_address_list(
        arguments.get("avoid_addresses"), field_name="avoid_addresses", required=False
    )
    # Combine target and avoid addresses while keeping target addresses prioritized.
    all_breakpoints = list(target_addrs)
    seen_bp_ints = set(target_addr_ints)
    for addr in avoid_addrs:
        val, _ = _normalize_address(addr)
        if val not in seen_bp_ints:
            seen_bp_ints.add(val)
            all_breakpoints.append(addr)

    target_args = arguments.get("args")
    cwd = arguments.get("cwd")
    fill_byte = _clamp_int(arguments.get("fill_byte"), _DEFAULT_FILL_BYTE, 0, 255)
    seed_bytes = _build_seed_bytes(arguments, session=session, target=target)
    ref_addr_ints = target_addr_ints | avoid_addr_ints

    max_iterations = _clamp_int(
        arguments.get("max_iterations"), _DEFAULT_MAX_ITERATIONS, 1, _MAX_ITERATIONS_CAP
    )
    max_solves = _clamp_int(
        arguments.get("max_solves"), _DEFAULT_MAX_SOLVES, 1, _MAX_SOLVES_CAP
    )
    max_flips_per_run = _clamp_int(
        arguments.get("max_flips_per_run"),
        _DEFAULT_MAX_FLIPS_PER_RUN,
        1,
        _MAX_FLIPS_PER_RUN_CAP,
    )
    constraint_limit = _clamp_int(
        arguments.get("constraint_limit"),
        _DEFAULT_CONSTRAINT_LIMIT,
        1,
        _MAX_CONSTRAINT_LIMIT,
    )
    step_timeout = _clamp_float(
        arguments.get("step_timeout"), _DEFAULT_STEP_TIMEOUT, 0.5, _MAX_STEP_TIMEOUT
    )
    time_budget_s = _clamp_float(
        arguments.get("time_budget_s"), _DEFAULT_TIME_BUDGET_S, 1.0, _MAX_TIME_BUDGET_S
    )

    t0 = time.monotonic()
    frontier: list[tuple[int, int, _FrontierItem]] = []
    # Secondary BFS/shallow-exploration queue for deferred continuations so a
    # deep non-target loop cannot permanently starve shallower earlier branches.
    explore_frontier: list[tuple[int, int, int, _FrontierItem]] = []
    seq = 0
    heapq.heappush(frontier, (0, seq, _FrontierItem(data=seed_bytes, depth=0)))
    seen_inputs: set[bytes] = {seed_bytes}
    # Maps (prefix_sig, ckey) -> cached SAT assignments (or None for UNSAT) so solutions
    # can be reused on other branches without extra SMT solves or false frontier_exhausted.
    solved_cache: dict[tuple[tuple[tuple[str, bool], ...], tuple[str, bool, str]], Any] = {}
    seen_edges: set[tuple[str, bool]] = set()
    seen_ckeys: set[tuple[str, bool, str]] = set()
    pc_flip_counts: dict[str, int] = {}
    pc_sat_counts: dict[str, int] = {}
    pc_unsat_counts: dict[str, int] = {}

    iterations = 0
    stagnant_iters = 0
    last_grew_best = False
    last_merged_progress = False
    explore_pops = 0
    solves = 0
    sat_solves = 0
    unsat_solves = 0
    solve_errors = 0
    last_solve_error: str | None = None
    timeouts = 0
    merged_candidates = 0
    continuations_queued = 0
    saturated_runs = 0
    filtered_library_constraints = 0
    filtered_tautology_constraints = 0
    filtered_duplicate_labels = 0
    lib_fallback_runs = 0
    unsat_pc_skips = 0
    max_constraint_depth = 0
    best_depth = 0
    best_unique_edges = 0
    best_item_depth = -1
    best_input = seed_bytes
    best_constraints: list[dict[str, Any]] = []
    last_stop_reason = "frontier_exhausted"
    last_stop_error: str | None = None
    last_state: dict[str, Any] = {}
    stop_reason = "frontier_exhausted"
    post_solve_replays_left: int | None = None

    while frontier or explore_frontier:
        elapsed = time.monotonic() - t0
        if elapsed >= time_budget_s:
            stop_reason = "time_budget"
            break
        if solves >= max_solves:
            if post_solve_replays_left is None or post_solve_replays_left <= 0:
                stop_reason = "max_solves"
                break
            post_solve_replays_left -= 1
        if iterations >= max_iterations:
            stop_reason = "max_iterations"
            break

        # Interleave shallow continuations when stagnant or periodically on
        # non-advancing steps so deep non-target loops cannot starve earlier branches.
        use_explore = False
        if not frontier:
            use_explore = True
        elif explore_frontier and not last_merged_progress and (
            stagnant_iters >= 2
            or (iterations >= 4 and iterations % 4 == 0 and not last_grew_best)
        ):
            use_explore = True

        if use_explore:
            _, _, _, item = heapq.heappop(explore_frontier)
            explore_pops += 1
            stagnant_iters = 0
        else:
            _, _, item = heapq.heappop(frontier)
        iterations += 1

        _start_target(session, target, target_args, cwd)
        session.write_stdin(item.data, symbolic=True)
        _safe_close_stdin(session)

        remaining = max(0.5, time_budget_s - (time.monotonic() - t0))
        run_timeout = min(step_timeout, remaining)

        matched = False
        matched_address: str | None = None
        matched_int: int | None = None
        last_stop_error = None
        last_state = {}

        try:
            brk_resp = session.break_at_addresses(all_breakpoints, timeout=run_timeout)
            brk_res = _unwrap_result(brk_resp)
            last_state = _unwrap_state(brk_resp)
            matched = bool(brk_res.get("matched", False))
            raw_matched = brk_res.get("matched_address")
            if raw_matched is not None:
                matched_int, matched_address = _normalize_address(raw_matched)
            if matched and matched_int is not None and matched_int in target_addr_ints:
                _cache_best_input(session, target, item.data)
                return {
                    "ok": True,
                    "reached": True,
                    "matched_address": matched_address,
                    "input_hex": item.data.hex(),
                    "input_utf8": item.data.decode("utf-8", errors="replace"),
                    "input_length": len(item.data),
                    "state": last_state or _safe_get_state(session),
                    "stats": {
                        "iterations": iterations,
                        "solves": solves,
                        "sat_solves": sat_solves,
                        "unsat_solves": unsat_solves,
                        "solve_errors": solve_errors,
                        "timeouts": timeouts,
                        "merged_candidates": merged_candidates,
                        "continuations_queued": continuations_queued,
                        "unique_inputs": len(seen_inputs),
                        "unique_edges": len(seen_edges),
                        "saturated_runs": saturated_runs,
                        "filtered_library_constraints": filtered_library_constraints,
                        "filtered_tautology_constraints": filtered_tautology_constraints,
                        "filtered_duplicate_labels": filtered_duplicate_labels,
                        "lib_fallback_runs": lib_fallback_runs,
                        "unsat_pc_skips": unsat_pc_skips,
                        "explore_pops": explore_pops,
                        "max_constraint_depth": max_constraint_depth,
                        "elapsed_s": round(time.monotonic() - t0, 3),
                    },
                }
            if matched and matched_int is not None and matched_int in avoid_addr_ints:
                last_stop_reason = "avoid_address"
            else:
                last_stop_reason = "not_matched"
        except Exception as exc:
            last_stop_reason = type(exc).__name__
            last_stop_error = str(exc)
            if "Timeout" in last_stop_reason:
                timeouts += 1

        if solves >= max_solves:
            continue

        timed_out = "Timeout" in last_stop_reason
        raw_constraints = _safe_get_constraints(session, constraint_limit)
        raw_depth_here = len(raw_constraints)
        is_saturated = raw_depth_here >= constraint_limit
        if is_saturated:
            saturated_runs += 1

        app_constraints, lib_constraints, dup_labels, tautologies = _classify_constraints(
            raw_constraints, ref_addr_ints
        )
        filtered_duplicate_labels += dup_labels
        filtered_tautology_constraints += tautologies

        used_lib_primary = False
        if app_constraints:
            constraints = app_constraints
            filtered_library_constraints += len(lib_constraints)
        elif lib_constraints:
            constraints = lib_constraints
            used_lib_primary = True
            lib_fallback_runs += 1
        else:
            constraints = []

        depth_here = len(constraints)

        if timed_out and not item.data.endswith(b"\n") and len(item.data) < _MAX_INPUT_LENGTH:
            newline_candidate = item.data + b"\n"
            if newline_candidate not in seen_inputs:
                seen_inputs.add(newline_candidate)
                seq += 1
                heapq.heappush(
                    frontier,
                    (
                        -(depth_here * 1000 + 50),
                        seq,
                        _FrontierItem(
                            data=newline_candidate,
                            depth=item.depth,
                            locked_keys=item.locked_keys,
                        ),
                    ),
                )

        if not constraints:
            if iterations == 1:
                fallback_pushed = False
                if not item.data.endswith(b"\n") and len(item.data) < _MAX_INPUT_LENGTH:
                    newline_candidate = item.data + b"\n"
                    if newline_candidate not in seen_inputs:
                        seen_inputs.add(newline_candidate)
                        seq += 1
                        heapq.heappush(
                            frontier,
                            (0, seq, _FrontierItem(data=newline_candidate, depth=0)),
                        )
                        fallback_pushed = True
                if all(b == 0 for b in item.data):
                    ascii_len = len(item.data)
                    ascii_candidate = (
                        (b"A" * (ascii_len - 1)) + b"\n" if ascii_len >= 2 else b"A\n"
                    )
                    if ascii_candidate not in seen_inputs:
                        seen_inputs.add(ascii_candidate)
                        seq += 1
                        heapq.heappush(
                            frontier,
                            (1, seq, _FrontierItem(data=ascii_candidate, depth=0)),
                        )
                        fallback_pushed = True
                if fallback_pushed:
                    continue
            if iterations == 1 and not frontier:
                stop_reason = "no_constraints"
            continue

        pc_norms: list[str] = []
        takens: list[bool] = []
        ckeys: list[tuple[str, bool, str]] = []
        for pos_idx, constraint in enumerate(constraints):
            raw_pc = constraint.get("pc", "")
            try:
                _, pc_norm = _normalize_address(raw_pc)
            except ValueError:
                pc_norm = str(raw_pc)
            taken = bool(constraint.get("taken", False))
            pc_norms.append(pc_norm)
            takens.append(taken)
            ckeys.append(_constraint_key(constraint, trace_pos=depth_here - pos_idx))

        run_edges = set(zip(pc_norms, takens))
        run_ckeys = set(ckeys)
        unique_edges_here = len(run_edges)
        new_edges = sum(1 for edge in run_edges if edge not in seen_edges)
        new_ckeys = sum(1 for ck in run_ckeys if ck not in seen_ckeys)
        seen_edges.update(run_edges)
        seen_ckeys.update(run_ckeys)

        grew_depth = depth_here > max_constraint_depth
        grew_unique_edges = unique_edges_here > best_unique_edges
        last_grew_best = (
            grew_unique_edges
            or (grew_depth and new_edges > 0)
            or (is_saturated and new_edges > 0)
        )
        if new_edges > 0 or grew_unique_edges:
            stagnant_iters = 0
        else:
            stagnant_iters += 1
        is_better_best = False
        if unique_edges_here > best_unique_edges:
            is_better_best = True
        elif unique_edges_here == best_unique_edges and depth_here > best_depth:
            is_better_best = True
        elif (
            unique_edges_here == best_unique_edges
            and depth_here == best_depth
            and depth_here > 0
        ):
            if new_edges > 0 or new_ckeys > 0 or item.depth > best_item_depth:
                is_better_best = True
        if is_better_best:
            best_unique_edges = unique_edges_here
            best_depth = depth_here
            best_item_depth = item.depth
            max_constraint_depth = max(max_constraint_depth, depth_here)
            best_input = item.data
            best_constraints = [_compact_constraint(c) for c in constraints[:8]]
        elif depth_here > max_constraint_depth:
            max_constraint_depth = depth_here

        novelty_bonus = (
            (2000 if new_edges > 0 else 0)
            + min(new_edges, 20) * 100
            + (200 if new_ckeys > 0 else 0)
        )
        # When a shorter branch uncovers brand-new CFG edges, let its immediate
        # forward children compete with deeper already-explored subtrees.
        if new_edges > 0 and unique_edges_here < best_unique_edges:
            novelty_bonus += (best_unique_edges - unique_edges_here) * 1000
        if new_edges == 0 and new_ckeys == 0:
            stagnation_penalty = 1200
        elif new_edges == 0:
            stagnation_penalty = 600
        else:
            stagnation_penalty = 0
        trace_progress_score = unique_edges_here * 1000 + min(depth_here, 64) * 10

        # On strictly forward-advancing runs, flip only the newest unlocked branch and
        # defer older branches to a low-priority continuation to avoid wasting solves.
        if item.start_idx == 0 and (
            grew_unique_edges
            or (grew_depth and new_edges > 0)
            or (is_saturated and new_edges > 0)
        ):
            run_flip_budget = 1
        else:
            run_flip_budget = max_flips_per_run

        # Two-pass candidate ordering within the scan window:
        # Pass 1 picks the newest unlocked constraint per distinct (pc, taken), preferring
        # less-explored PCs (breaking ties by recency), so a tight loop does not consume the
        # entire flip budget before earlier branches are tried.
        # Pass 2 fills any remaining budget in recency order (preserving disjoint-merge on
        # single-PC non-short-circuit loops).
        if run_flip_budget == 1:
            ordered_indices = list(range(item.start_idx, depth_here))
        else:
            pass1: list[int] = []
            pass2: list[int] = []
            seen_run_edge_for_pass1: set[tuple[str, bool]] = set()
            for idx in range(item.start_idx, depth_here):
                edge = (pc_norms[idx], takens[idx])
                if ckeys[idx] not in item.locked_keys and edge not in seen_run_edge_for_pass1:
                    seen_run_edge_for_pass1.add(edge)
                    pass1.append(idx)
                else:
                    pass2.append(idx)
            pass1.sort(
                key=lambda i: (
                    1 if (pc_unsat_counts.get(pc_norms[i], 0) > 0 and pc_sat_counts.get(pc_norms[i], 0) == 0) else 0,
                    1 if (pc_norms[i], not takens[i]) in seen_edges else 0,
                    pc_flip_counts.get(pc_norms[i], 0),
                    i,
                )
            )
            ordered_indices = pass1 + pass2

        flips_this_run = 0
        has_more_constraints = False
        next_start_idx = depth_here
        run_flips: list[tuple[dict[int, int], tuple[str, bool, str], bool]] = []
        for order_pos, idx in enumerate(ordered_indices):
            if flips_this_run >= run_flip_budget:
                has_more_constraints = True
                next_start_idx = min(ordered_indices[order_pos:])
                break
            if solves >= max_solves:
                stop_reason = "max_solves"
                break
            if time.monotonic() - t0 >= time_budget_s:
                stop_reason = "time_budget"
                break

            constraint = constraints[idx]
            label = constraint.get("label")
            if not label:
                continue

            pc_norm = pc_norms[idx]
            ckey = ckeys[idx]
            if ckey in item.locked_keys:
                continue
            if (
                pc_sat_counts.get(pc_norm, 0) == 0
                and pc_unsat_counts.get(pc_norm, 0) >= _UNSAT_PC_CIRCUIT_BREAKER
            ):
                unsat_pc_skips += 1
                continue

            # Bound prefix_sig to a local window of preceding branches so sliding-window
            # truncation at constraint_limit does not invalidate solved_keys.
            prefix_end = min(depth_here, idx + 1 + _PREFIX_SIG_WINDOW)
            prefix_sig = tuple(
                (pc_norms[j], takens[j]) for j in range(prefix_end - 1, idx, -1)
            )
            solve_key = (prefix_sig, ckey)

            if solve_key in solved_cache:
                cached_assignments = solved_cache[solve_key]
                if cached_assignments is None:
                    continue
                assignments = cached_assignments
            else:
                solves += 1
                try:
                    solve_resp = session.solve_path_constraint(str(label), negate=True)
                except Exception as exc:
                    solve_errors += 1
                    last_solve_error = f"{type(exc).__name__}: {exc}"
                    unsat_solves += 1
                    pc_unsat_counts[pc_norm] = pc_unsat_counts.get(pc_norm, 0) + 1
                    solved_cache[solve_key] = None
                    continue

                solve_res = _unwrap_result(solve_resp)
                if solve_res.get("status") != "sat":
                    unsat_solves += 1
                    pc_unsat_counts[pc_norm] = pc_unsat_counts.get(pc_norm, 0) + 1
                    solved_cache[solve_key] = None
                    continue

                sat_solves += 1
                pc_sat_counts[pc_norm] = pc_sat_counts.get(pc_norm, 0) + 1
                assignments = solve_res.get("assignments")
                solved_cache[solve_key] = assignments

            candidate = _apply_assignments(item.data, assignments, fill_byte=fill_byte)
            if candidate in seen_inputs:
                continue

            seen_inputs.add(candidate)
            flips_this_run += 1
            pc_flip_counts[pc_norm] = pc_flip_counts.get(pc_norm, 0) + 1
            seq += 1
            flipped_lock = (ckey[0], not ckey[1], ckey[2])
            child_locked = item.locked_keys | {flipped_lock}
            opp_unseen = (pc_norm, not takens[idx]) not in seen_edges
            run_flips.append((_changed_offsets(item.data, candidate), flipped_lock, opp_unseen))
            diversity_penalty = min(pc_flip_counts[pc_norm] - 1, 20) * 120
            opposite_unseen_bonus = 1500 if opp_unseen else 0
            # When an explore continuation opens a shallower branch, lift its
            # children above the current deep plateau so they actually execute.
            explore_boost = (
                max(0, (best_unique_edges - unique_edges_here) * 1000 + stagnation_penalty + 2500)
                if use_explore
                else 0
            )
            # Prioritize unique-edge progress, newly discovered edges/constraints,
            # unseen opposite branch directions, deeper forward flip chains, and
            # less-explored PCs to avoid loop traps.
            priority = -(
                trace_progress_score
                + novelty_bonus
                + opposite_unseen_bonus
                + explore_boost
                + (item.depth + 1) * 20
                - idx * 15
                - diversity_penalty
                - stagnation_penalty
            )
            heapq.heappush(
                frontier,
                (
                    priority,
                    seq,
                    _FrontierItem(
                        data=candidate,
                        depth=item.depth + 1,
                        locked_keys=child_locked,
                    ),
                ),
            )

        # If application constraints yielded no flips and no continuation remains, try a
        # bounded fallback on shared-library constraints (e.g., libc strcmp/memcmp checks).
        if (
            not used_lib_primary
            and flips_this_run == 0
            and not has_more_constraints
            and lib_constraints
            and solves < max_solves
            and stop_reason != "time_budget"
        ):
            lib_fallback_runs += 1
            lib_budget = min(2, max_flips_per_run)
            lib_depth = len(lib_constraints)
            for l_idx, l_constraint in enumerate(lib_constraints):
                if flips_this_run >= lib_budget:
                    break
                if solves >= max_solves:
                    stop_reason = "max_solves"
                    break
                if time.monotonic() - t0 >= time_budget_s:
                    stop_reason = "time_budget"
                    break
                l_label = l_constraint.get("label")
                if not l_label:
                    continue
                l_ckey = _constraint_key(l_constraint, trace_pos=lib_depth - l_idx)
                l_pc = l_ckey[0]
                if l_ckey in item.locked_keys:
                    continue
                if (
                    pc_sat_counts.get(l_pc, 0) == 0
                    and pc_unsat_counts.get(l_pc, 0) >= _UNSAT_PC_CIRCUIT_BREAKER
                ):
                    unsat_pc_skips += 1
                    continue
                l_solve_key = ((), l_ckey)
                if l_solve_key in solved_cache:
                    cached_assignments = solved_cache[l_solve_key]
                    if cached_assignments is None:
                        continue
                    assignments = cached_assignments
                else:
                    solves += 1
                    try:
                        solve_resp = session.solve_path_constraint(str(l_label), negate=True)
                    except Exception as exc:
                        solve_errors += 1
                        last_solve_error = f"{type(exc).__name__}: {exc}"
                        unsat_solves += 1
                        pc_unsat_counts[l_pc] = pc_unsat_counts.get(l_pc, 0) + 1
                        solved_cache[l_solve_key] = None
                        continue
                    solve_res = _unwrap_result(solve_resp)
                    if solve_res.get("status") != "sat":
                        unsat_solves += 1
                        pc_unsat_counts[l_pc] = pc_unsat_counts.get(l_pc, 0) + 1
                        solved_cache[l_solve_key] = None
                        continue
                    sat_solves += 1
                    pc_sat_counts[l_pc] = pc_sat_counts.get(l_pc, 0) + 1
                    assignments = solve_res.get("assignments")
                    solved_cache[l_solve_key] = assignments

                candidate = _apply_assignments(item.data, assignments, fill_byte=fill_byte)
                if candidate in seen_inputs:
                    continue
                seen_inputs.add(candidate)
                flips_this_run += 1
                pc_flip_counts[l_pc] = pc_flip_counts.get(l_pc, 0) + 1
                seq += 1
                flipped_lock = (l_ckey[0], not l_ckey[1], l_ckey[2])
                heapq.heappush(
                    frontier,
                    (
                        -(trace_progress_score + (item.depth + 1) * 20 - 200),
                        seq,
                        _FrontierItem(
                            data=candidate,
                            depth=item.depth + 1,
                            locked_keys=item.locked_keys | {flipped_lock},
                        ),
                    ),
                )

        if (
            has_more_constraints
            and item.continuation_count < _MAX_CONTINUATIONS_PER_INPUT
            and solves < max_solves
            and stop_reason != "time_budget"
        ):
            seq += 1
            continuations_queued += 1
            heapq.heappush(
                explore_frontier,
                (
                    item.depth,
                    item.continuation_count,
                    seq,
                    _FrontierItem(
                        data=item.data,
                        depth=item.depth,
                        locked_keys=item.locked_keys,
                        start_idx=next_start_idx,
                        continuation_count=item.continuation_count + 1,
                    ),
                ),
            )

        merged_pushed = False
        if len(run_flips) >= 2:
            merged_patches: dict[int, int] = {}
            merged_locks: set[tuple[str, bool, str]] = set()
            merged_count = 0
            merged_has_unseen = False
            for diff, lock_key, opp_unseen in run_flips:
                if not diff or any(off in merged_patches for off in diff):
                    continue
                merged_patches.update(diff)
                merged_locks.add(lock_key)
                merged_count += 1
                if opp_unseen:
                    merged_has_unseen = True
            if merged_count >= 2:
                combined = _apply_offset_map(item.data, merged_patches)
                if combined not in seen_inputs:
                    seen_inputs.add(combined)
                    merged_candidates += 1
                    merged_pushed = True
                    seq += 1
                    # On plateau/continuation runs (where run_flip_budget > 1), prioritize
                    # disjoint merged flips ahead of individual flips from the same run,
                    # without preempting genuinely unseen-edge branches elsewhere.
                    merged_explore_boost = (
                        max(0, (best_unique_edges - unique_edges_here) * 1000 + stagnation_penalty + 2500)
                        if use_explore
                        else 0
                    )
                    merged_priority = -(
                        trace_progress_score
                        + novelty_bonus
                        + (1500 if merged_has_unseen else 0)
                        + merged_explore_boost
                        + (item.depth + merged_count) * 20
                        + 5
                    )
                    heapq.heappush(
                        frontier,
                        (
                            merged_priority,
                            seq,
                            _FrontierItem(
                                data=combined,
                                depth=item.depth + merged_count,
                                locked_keys=item.locked_keys | frozenset(merged_locks),
                            ),
                        ),
                    )

        last_merged_progress = merged_pushed and new_ckeys > 0 and unique_edges_here <= 2
        if solves >= max_solves:
            stop_reason = "max_solves"
            if post_solve_replays_left is None:
                post_solve_replays_left = flips_this_run + (1 if merged_pushed else 0)
            if post_solve_replays_left <= 0:
                break

        if stop_reason == "time_budget":
            break

    _cache_best_input(session, target, best_input)
    return {
        "ok": True,
        "reached": False,
        "stop_reason": stop_reason,
        "last_run_stop_reason": last_stop_reason,
        "last_run_stop_error": last_stop_error,
        "last_solve_error": last_solve_error,
        "best_input_hex": best_input.hex(),
        "best_input_utf8": best_input.decode("utf-8", errors="replace"),
        "best_input_length": len(best_input),
        "best_constraint_depth": max_constraint_depth,
        "best_constraints": best_constraints,
        "state": last_state or _safe_get_state(session),
        "stats": {
            "iterations": iterations,
            "solves": solves,
            "sat_solves": sat_solves,
            "unsat_solves": unsat_solves,
            "solve_errors": solve_errors,
            "timeouts": timeouts,
            "merged_candidates": merged_candidates,
            "continuations_queued": continuations_queued,
            "unique_inputs": len(seen_inputs),
            "unique_edges": len(seen_edges),
            "saturated_runs": saturated_runs,
            "filtered_library_constraints": filtered_library_constraints,
            "filtered_tautology_constraints": filtered_tautology_constraints,
            "filtered_duplicate_labels": filtered_duplicate_labels,
            "lib_fallback_runs": lib_fallback_runs,
            "unsat_pc_skips": unsat_pc_skips,
            "remaining_frontier": len(frontier) + len(explore_frontier),
            "explore_pops": explore_pops,
            "max_constraint_depth": max_constraint_depth,
            "elapsed_s": round(time.monotonic() - t0, 3),
        },
    }


concolic_search = _run_concolic_search
probe_stdin = _run_probe_stdin

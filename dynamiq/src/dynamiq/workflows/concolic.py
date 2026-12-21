"""ACI tool extensions providing bounded concolic search and symbolic probing over AnalysisSession."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
import bisect
import heapq
import os
import re
import time
from typing import Any

from dynamiq.cfg import PersistentBinaryCFG, PersistentBranchHistory, hash_path_branch


_DEFAULT_INPUT_LENGTH = 32
_MAX_INPUT_LENGTH = 4096
_DEFAULT_FILL_BYTE = 0
_DEFAULT_MAX_ITERATIONS = 96
_MAX_ITERATIONS_CAP = 512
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
_REG_EXPR_RE = re.compile(r"^%?([a-zA-Z][a-zA-Z0-9]*)\s*(?:([+-])\s*(0x[0-9a-fA-F]+|\d+))?$")
_VALID_BRANCH_POLICIES = frozenset({"context_sensitive", "path_sensitive"})
_MAX_COVERAGE_CORPUS = 32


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
                "Bounded concolic search over target execution paths with SymFit's SMT solver. "
                "When target_addresses is provided, runs in directed mode using persistent Rizin+dynamic "
                "CFG gradients to prioritize testcases toward target_addresses. When target_addresses is "
                "omitted/empty, runs in coverage mode to maximize code coverage (and discover dynamic "
                "indirect call targets). Branch flipping is context-sensitive by default "
                "(pc, direction, calling_context), or path-sensitive (full symbolic branch trace) when "
                "requested via branch_policy. For inputs behind an opaque transform (checksums, "
                "compression, encoding, encryption), pass a valid concrete envelope in seed_hex/seed_utf8 "
                "and set symbolize_at_address + symbolize_buffer + symbolize_length to symbolize the "
                "decoded guest memory buffer mid-execution and return solved_buffer_hex."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to the target executable.",
                    },
                    "target_addresses": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Optional goal hex addresses to reach. When specified, runs in directed mode "
                            "(prioritizing testcases via persistent CFG gradients). When omitted or empty, "
                            "runs in coverage mode to maximize code coverage."
                        ),
                    },
                    "avoid_addresses": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Failure/exit hex addresses to stop early and flip from.",
                    },
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional target argv.",
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory.",
                    },
                    "seed_hex": {
                        "type": "string",
                        "description": "Optional hex seed prefix (right-padded to input_length with fill_byte).",
                    },
                    "seed_utf8": {
                        "type": "string",
                        "description": "Optional UTF-8 seed prefix (right-padded to input_length with fill_byte).",
                    },
                    "input_length": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_INPUT_LENGTH,
                        "default": _DEFAULT_INPUT_LENGTH,
                        "description": "Exact stdin byte length (default filled/padded with fill_byte).",
                    },
                    "fill_byte": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 255,
                        "default": _DEFAULT_FILL_BYTE,
                        "description": "Fill/pad byte 0-255 (default 0).",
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
                        "description": "Sparse {offset, value} overrides applied to the seed buffer.",
                    },
                    "use_last_best": {
                        "type": "boolean",
                        "default": False,
                        "description": "Resume from this session's previous best/matched input.",
                    },
                    "append_newline": {
                        "type": "boolean",
                        "default": False,
                        "description": "End seed buffer with 0x0a for line-buffered readers.",
                    },
                    "max_iterations": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_ITERATIONS_CAP,
                        "default": _DEFAULT_MAX_ITERATIONS,
                        "description": "Max replay iterations.",
                    },
                    "max_solves": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_SOLVES_CAP,
                        "default": _DEFAULT_MAX_SOLVES,
                        "description": "Max SMT solve calls.",
                    },
                    "max_flips_per_run": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_FLIPS_PER_RUN_CAP,
                        "default": _DEFAULT_MAX_FLIPS_PER_RUN,
                        "description": "Max new candidates derived per replay.",
                    },
                    "constraint_limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_CONSTRAINT_LIMIT,
                        "default": _DEFAULT_CONSTRAINT_LIMIT,
                        "description": "Max newest path constraints inspected per replay.",
                    },
                    "step_timeout": {
                        "type": "number",
                        "minimum": 0.5,
                        "maximum": _MAX_STEP_TIMEOUT,
                        "default": _DEFAULT_STEP_TIMEOUT,
                        "description": "Per-replay timeout in seconds.",
                    },
                    "time_budget_s": {
                        "type": "number",
                        "minimum": 1.0,
                        "maximum": _MAX_TIME_BUDGET_S,
                        "default": _DEFAULT_TIME_BUDGET_S,
                        "description": "Total wall-clock budget in seconds.",
                    },
                    "branch_policy": {
                        "type": "string",
                        "enum": ["context_sensitive", "path_sensitive"],
                        "default": "context_sensitive",
                        "description": (
                            "Branch flipping policy: 'context_sensitive' (default; identifies branches "
                            "by 3-tuple (pc, direction, calling_context)) or 'path_sensitive' (full "
                            "symbolic branch trace for fine-grained path-dependent exploration)."
                        ),
                    },
                    "symbolize_at_address": {
                        "type": "string",
                        "description": "Post-decode hex PC: run stdin concretely to here, then symbolize guest memory.",
                    },
                    "symbolize_buffer": {
                        "type": "string",
                        "description": "Buffer location at symbolize_at_address: hex address ('0x...'), register expr ('rdi', 'rbp-0x40'), or pointer deref ('[rsi+8]', '[rdi+0x10]').",
                    },
                    "symbolize_length": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_INPUT_LENGTH,
                        "description": "Byte length of the buffer to symbolize at symbolize_at_address.",
                    },
                    "buffer_seed_hex": {
                        "type": "string",
                        "description": "Optional initial hex override for the symbolized buffer (default: live guest bytes).",
                    },
                },
                "required": ["target"],
                "additionalProperties": False,
            },
        },
        {
            "name": "probe_target",
            "description": (
                "Single-run concrete or symbolic probe: run target (with stdin or argv/file args) "
                "until any address in addresses (or exit/timeout), returning matched_address, state, "
                "newest path constraints, and optional registers or disassembly."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to the target executable.",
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
                        "description": "Optional target argv.",
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory.",
                    },
                    "seed_hex": {
                        "type": "string",
                        "description": "Optional hex seed prefix.",
                    },
                    "seed_utf8": {
                        "type": "string",
                        "description": "Optional UTF-8 seed prefix.",
                    },
                    "input_length": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": _MAX_INPUT_LENGTH,
                        "default": _DEFAULT_INPUT_LENGTH,
                        "description": "Exact stdin byte length (0 skips stdin; omitted with args also skips default stdin).",
                    },
                    "fill_byte": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 255,
                        "default": _DEFAULT_FILL_BYTE,
                        "description": "Fill/pad byte 0-255 (default 0).",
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
                        "description": "Sparse {offset, value} overrides applied to stdin.",
                    },
                    "use_last_best": {
                        "type": "boolean",
                        "default": False,
                        "description": "Probe this session's previous best/matched input.",
                    },
                    "append_newline": {
                        "type": "boolean",
                        "default": False,
                        "description": "End stdin with 0x0a.",
                    },
                    "symbolic": {
                        "type": "boolean",
                        "default": True,
                        "description": "Taint stdin symbolically (set false for fast concrete verification).",
                    },
                    "close_stdin": {
                        "type": "boolean",
                        "default": True,
                        "description": "Close stdin after writing so EOF readers do not block.",
                    },
                    "timeout": {
                        "type": "number",
                        "minimum": 0.5,
                        "maximum": _MAX_STEP_TIMEOUT,
                        "default": _DEFAULT_STEP_TIMEOUT,
                        "description": "Break timeout in seconds.",
                    },
                    "constraint_limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _MAX_CONSTRAINT_LIMIT,
                        "default": _DEFAULT_CONSTRAINT_LIMIT,
                        "description": "Max newest path constraints to return.",
                    },
                    "include_registers": {
                        "type": "boolean",
                        "default": False,
                        "description": "Include register values at stop.",
                    },
                    "disassemble_count": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 64,
                        "default": 0,
                        "description": "Disassemble N instructions at stop PC if > 0.",
                    },
                },
                "required": ["target", "addresses"],
                "additionalProperties": False,
            },
        },
    ]


def _normalize_workflow_arguments(arguments: Any) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        return {}
    normalized: dict[str, Any] = {}
    for key, value in arguments.items():
        if value is None:
            continue
        if key in {"target_addresses", "avoid_addresses", "addresses"}:
            if isinstance(value, (tuple, set)):
                value = list(value)
        elif key == "args":
            if isinstance(value, str):
                value = [value]
            elif isinstance(value, (tuple, set)):
                value = list(value)
        elif key in {"seed_hex", "buffer_seed_hex"} and isinstance(value, str):
            cleaned = "".join(value.split())
            if cleaned.startswith(("0x", "0X")):
                cleaned = cleaned[2:]
            value = cleaned
        normalized[key] = value
    return normalized


def _compute_workflow_hint(
    workflow: str,
    payload: dict[str, Any],
    *,
    symbolic: bool = True,
    constraint_limit: int | None = None,
) -> str | None:
    if workflow in {"probe_target", "probe_stdin"}:
        if payload.get("matched"):
            return None
        if not symbolic:
            return None
        app_c = payload.get("app_constraint_count")
        if isinstance(app_c, int) and app_c > 0:
            return (
                f"Observed {app_c} symbolic app constraint(s) without hitting the target; "
                "concolic_search can explore these branches automatically with target_addresses/avoid_addresses."
            )
        if app_c == 0:
            return (
                "Observed 0 symbolic app constraints; if input is checksummed, decoded, or passed "
                "via argv/file, try concolic_search with symbolize_at_address + symbolize_buffer, "
                "or inspect statically."
            )
        return None

    if workflow == "concolic_search":
        if payload.get("reached") or payload.get("mode") == "coverage":
            return None
        stats = payload.get("stats") if isinstance(payload.get("stats"), dict) else {}
        stop_reason = str(payload.get("stop_reason") or "").strip().lower()
        solves = int(stats.get("solves") or 0)
        unsat = int(stats.get("unsat_solves") or 0)
        max_depth = int(stats.get("max_constraint_depth") or 0)
        last_err = str(payload.get("last_solve_error") or "").lower()

        if constraint_limit and max_depth >= constraint_limit:
            return (
                f"Constraint depth hit constraint_limit ({constraint_limit}); narrow early loops "
                "with avoid_addresses or start past them using symbolize_at_address + symbolize_buffer."
            )
        if solves >= 4 and (unsat / solves) >= 0.75:
            return (
                f"High UNSAT rate ({unsat}/{solves}); verify input_length/seed framing and "
                "avoid_addresses, use symbolize_at_address + symbolize_buffer for transformed inputs, "
                "or inspect statically."
            )
        if max_depth == 0 or "unknown" in last_err:
            return (
                "No actionable symbolic constraints solved; if input passes through a decoder, "
                "checksum, or opaque check, try symbolize_at_address + symbolize_buffer or inspect statically."
            )
        if stop_reason in {"time_budget", "max_solves", "max_iterations"}:
            if payload.get("best_input_hex") or payload.get("best_buffer_hex"):
                return (
                    f"Stopped at {stop_reason} with partial progress; you can resume via "
                    "use_last_best=true with tighter avoid_addresses or a larger budget."
                )
        return None

    return None


def call_workflow_tool(name: str, arguments: dict[str, Any], session: Any) -> dict[str, Any]:
    """Dispatch an ACI extension tool call against an AnalysisSession."""
    args = _normalize_workflow_arguments(arguments)
    if name == "concolic_search":
        return _run_concolic_search(args, session)
    if name in {"probe_target", "probe_stdin"}:
        return _run_probe_target(args, session)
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


def _has_explicit_stdin_seed(arguments: dict[str, Any]) -> bool:
    """Return True when the caller explicitly requested stdin seed data."""
    if arguments.get("seed_hex") is not None and str(arguments.get("seed_hex")).strip() != "":
        return True
    if arguments.get("seed_utf8") is not None:
        return True
    if arguments.get("seed_patches"):
        return True
    if bool(arguments.get("use_last_best", False)):
        return True
    if bool(arguments.get("append_newline", False)):
        return True
    raw_len = arguments.get("input_length")
    if raw_len is not None:
        try:
            return _parse_int(raw_len) > 0
        except ValueError:
            return True
    return False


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


def _apply_assignments(
    base: bytes,
    assignments: Any,
    *,
    fill_byte: int = 0,
    offset_base: int = 0,
    fixed_length: bool = False,
) -> bytes:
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
            offset = _parse_int(patch["offset"]) - offset_base
            value = _parse_int(patch["value"]) & 0xFF
        except ValueError:
            continue
        if offset < 0 or offset >= _MAX_INPUT_LENGTH:
            continue
        if offset >= len(buf):
            if fixed_length:
                continue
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


def _normalize_context(raw_ctx: Any) -> str:
    if raw_ctx is None or raw_ctx == "":
        return "0x0"
    try:
        _, norm = _normalize_address(raw_ctx)
        return norm
    except ValueError:
        return str(raw_ctx)


def _compact_constraint(item: dict[str, Any]) -> dict[str, Any]:
    expr = str(item.get("expression", ""))
    if len(expr) > _MAX_EXPR_PREVIEW:
        expr = expr[: _MAX_EXPR_PREVIEW - 3] + "..."
    out: dict[str, Any] = {
        "label": str(item.get("label", "")),
        "pc": str(item.get("pc", "")),
        "taken": bool(item.get("taken", False)),
        "expression": expr,
    }
    if item.get("context") is not None:
        out["context"] = _normalize_context(item.get("context"))
    return out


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


def _build_cfg_distance_map(
    target: str,
    goal_addrs: set[int],
    cwd: str | None = None,
) -> tuple[list[int], dict[int, int], int, dict[tuple[int, bool], int]]:
    """Compute inter-procedural + intra-function CFG edge distances via persistent Rizin CFG."""
    if not goal_addrs:
        return [], {}, 0, {}
    cfg = PersistentBinaryCFG.load_or_build(target, cwd=cwd)
    if cfg is None:
        return [], {}, 0, {}
    return cfg.compute_distance_map(goal_addrs)


def _cfg_pc_distance(
    pc_int: int | None,
    fn_list: list[int],
    dist_map: dict[int, int],
) -> int | None:
    if pc_int is None or not fn_list or not dist_map:
        return None
    idx = bisect.bisect_right(fn_list, pc_int) - 1
    if idx < 0:
        return None
    return dist_map.get(fn_list[idx])


def _resolve_buffer_address(
    session: Any,
    literal_addr: int | None,
    reg_expr: str | None,
) -> int:
    if literal_addr is not None:
        return literal_addr
    if not reg_expr:
        raise ValueError("symbolize_buffer is required")
    expr = reg_expr.strip()
    deref = False
    if expr.startswith("[") and expr.endswith("]"):
        deref = True
        expr = expr[1:-1].strip()
    addr: int | None = None
    try:
        addr, _ = _normalize_address(expr)
    except ValueError:
        addr = None
    if addr is None:
        m = _REG_EXPR_RE.match(expr)
        if not m:
            raise ValueError(f"invalid symbolize_buffer expression: {reg_expr!r}")
        reg_name = m.group(1).lower()
        sign = m.group(2)
        off_str = m.group(3)
        offset = int(off_str, 0) if off_str else 0
        if sign == "-":
            offset = -offset
        regs_resp = _unwrap_result(session.get_registers())
        regs = regs_resp.get("registers", regs_resp)
        if not isinstance(regs, dict):
            raise ValueError("failed to read registers to resolve symbolize_buffer")
        val: int | None = None
        for k, v in regs.items():
            if str(k).lower() == reg_name:
                val = _parse_int(v)
                break
        if val is None:
            raise ValueError(f"register {reg_name!r} not found in session registers")
        addr = val + offset
    if deref:
        raw_ptr = _read_guest_bytes(session, addr, 8)
        addr = int.from_bytes(raw_ptr, byteorder="little", signed=False)
    return addr


def _read_guest_bytes(session: Any, address: int, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    cur = address
    while remaining > 0:
        n = min(remaining, 256)
        resp = _unwrap_result(session.read_memory(hex(cur), n))
        raw_hex = str(resp.get("bytes", "")).strip()
        if raw_hex.lower().startswith("0x"):
            raw_hex = raw_hex[2:]
        data = bytes.fromhex(raw_hex) if raw_hex else b""
        if len(data) < n:
            data += b"\x00" * (n - len(data))
        chunks.append(data[:n])
        cur += n
        remaining -= n
    return b"".join(chunks)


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


def _safe_get_indirect_edges(session: Any) -> list[dict[str, Any]]:
    getter = getattr(session, "get_indirect_edges", None)
    if not callable(getter):
        return []
    try:
        resp = getter()
    except Exception:
        return []
    result = _unwrap_result(resp)
    raw = result.get("edges")
    if not isinstance(raw, list):
        return []
    return [e for e in raw if isinstance(e, dict)]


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


def _run_probe_target(arguments: dict[str, Any], session: Any) -> dict[str, Any]:
    arguments = _normalize_workflow_arguments(arguments)
    target = arguments.get("target")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty string")
    addresses, addr_ints = _normalize_address_list(
        arguments.get("addresses"), field_name="addresses", required=True
    )
    target_args = arguments.get("args")
    cwd = arguments.get("cwd")
    has_args = isinstance(target_args, list) and len(target_args) > 0
    raw_input_length = arguments.get("input_length")
    explicit_zero_stdin = False
    if raw_input_length is not None:
        try:
            explicit_zero_stdin = _parse_int(raw_input_length) == 0
        except ValueError:
            explicit_zero_stdin = False
    skip_stdin = explicit_zero_stdin or (has_args and not _has_explicit_stdin_seed(arguments))
    seed_bytes = b"" if skip_stdin else _build_seed_bytes(arguments, session=session, target=target)
    symbolic = bool(arguments.get("symbolic", True))
    close_stdin = bool(arguments.get("close_stdin", True))
    timeout = _clamp_float(arguments.get("timeout"), _DEFAULT_STEP_TIMEOUT, 0.5, _MAX_STEP_TIMEOUT)
    constraint_limit = _clamp_int(
        arguments.get("constraint_limit"), 24, 1, _MAX_CONSTRAINT_LIMIT
    )
    include_registers = bool(arguments.get("include_registers", False))
    disassemble_count = _clamp_int(arguments.get("disassemble_count"), 0, 0, 64)

    _start_target(session, target, target_args, cwd)
    if not skip_stdin:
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
    # Persist any dynamic icall/ijmp targets observed during probe into the binary's CFG.
    probe_cfg = PersistentBinaryCFG.load_or_build(target, cwd=cwd)
    if probe_cfg is not None:
        probe_cfg.merge_indirect_edges(_safe_get_indirect_edges(session))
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

    hint = _compute_workflow_hint("probe_target", payload, symbolic=symbolic)
    if hint:
        payload["hint"] = hint

    return payload


def _run_concolic_search(arguments: dict[str, Any], session: Any) -> dict[str, Any]:
    arguments = _normalize_workflow_arguments(arguments)
    target = arguments.get("target")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty string")

    target_addrs, target_addr_ints = _normalize_address_list(
        arguments.get("target_addresses"), field_name="target_addresses", required=False
    )
    avoid_addrs, avoid_addr_ints = _normalize_address_list(
        arguments.get("avoid_addresses"), field_name="avoid_addresses", required=False
    )
    directed_mode = bool(target_addr_ints)
    mode = "directed" if directed_mode else "coverage"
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
    raw_sym_at = arguments.get("symbolize_at_address")
    explicit_stdin = _has_explicit_stdin_seed(arguments)
    buffer_mode_requested = raw_sym_at is not None and str(raw_sym_at).strip() != ""
    send_buffer_mode_stdin = explicit_stdin
    seed_bytes = (
        b""
        if (buffer_mode_requested and not send_buffer_mode_stdin)
        else _build_seed_bytes(arguments, session=session, target=target)
    )
    raw_branch_policy = str(arguments.get("branch_policy") or "context_sensitive").strip().lower()
    if raw_branch_policy not in _VALID_BRANCH_POLICIES:
        raise ValueError(
            f"branch_policy must be one of {sorted(_VALID_BRANCH_POLICIES)}, got {raw_branch_policy!r}"
        )
    branch_policy = raw_branch_policy
    path_sensitive = branch_policy == "path_sensitive"
    persistent_cfg = PersistentBinaryCFG.load_or_build(target, cwd=cwd)
    branch_history = PersistentBranchHistory.load_or_create(
        target, cwd=cwd, cfg=persistent_cfg
    )

    def _compute_cfg_state(active_goals: set[int]) -> tuple[list[int], dict[int, int], int, dict[tuple[int, bool], int], bool, int]:
        if not directed_mode or not active_goals or persistent_cfg is None:
            return [], {}, 0, {}, False, 1000
        fn_l, d_map, m_dist, e_dist = persistent_cfg.compute_distance_map(active_goals)
        grad_active = bool(e_dist) or bool(d_map)
        edge_max = (max(m_dist, 1) + 1) * 1000
        return fn_l, d_map, m_dist, e_dist, grad_active, edge_max

    cfg_fn_list, cfg_dist_map, cfg_max_dist, cfg_edge_dist, cfg_gradient_active, cfg_edge_max = (
        _compute_cfg_state(target_addr_ints)
    )
    cfg_inf = 10**9

    symbolize_at_addr: str | None = None
    buffer_mode = False
    sym_buf_literal_addr: int | None = None
    sym_buf_reg_expr: str | None = None
    sym_buf_len = 0
    initial_buffer_bytes: bytes | None = None
    if buffer_mode_requested:
        _, symbolize_at_addr = _normalize_address(raw_sym_at)
        buffer_mode = True
        raw_buf_unified = arguments.get("symbolize_buffer")
        raw_buf_addr = arguments.get("symbolize_buffer_address")
        raw_buf_reg = arguments.get("symbolize_buffer_register")
        if raw_buf_unified is not None and str(raw_buf_unified).strip():
            spec_str = str(raw_buf_unified).strip()
            try:
                sym_buf_literal_addr, _ = _normalize_address(spec_str)
            except ValueError:
                sym_buf_reg_expr = spec_str
        elif raw_buf_addr is not None and str(raw_buf_addr).strip():
            sym_buf_literal_addr, _ = _normalize_address(raw_buf_addr)
        elif raw_buf_reg is not None and str(raw_buf_reg).strip():
            sym_buf_reg_expr = str(raw_buf_reg).strip()
        else:
            raise ValueError(
                "symbolize_buffer (hex address or register expression) is required when symbolize_at_address is set"
            )
        raw_sym_len = arguments.get("symbolize_length")
        if raw_sym_len is None:
            raise ValueError("symbolize_length is required when symbolize_at_address is set")
        sym_buf_len = _clamp_int(raw_sym_len, 32, 1, _MAX_INPUT_LENGTH)
        raw_buf_seed = arguments.get("buffer_seed_hex")
        if raw_buf_seed is not None and str(raw_buf_seed).strip():
            bs = _parse_hex_bytes(str(raw_buf_seed))
            if len(bs) < sym_buf_len:
                bs = bs + bytes([fill_byte]) * (sym_buf_len - len(bs))
            initial_buffer_bytes = bs[:sym_buf_len]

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
        _MAX_CONSTRAINT_LIMIT if (cfg_max_dist >= 3 or len(cfg_edge_dist) >= 100 or path_sensitive) else _DEFAULT_CONSTRAINT_LIMIT,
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
    initial_item_data = (
        (initial_buffer_bytes if initial_buffer_bytes is not None else b"")
        if buffer_mode
        else seed_bytes
    )
    heapq.heappush(frontier, (0, seq, _FrontierItem(data=initial_item_data, depth=0)))
    seen_inputs: set[bytes] = {initial_item_data} if initial_item_data else set()
    # Maps solve_key -> cached SAT assignments (or None for UNSAT) so solutions
    # can be reused without extra SMT solves or false frontier_exhausted.
    solved_cache: dict[Any, Any] = {}
    seen_edges: set[tuple[str, bool]] = set()
    seen_ctx_edges: set[tuple[str, bool, str]] = set()
    seen_branch_units: set[Any] = set()
    seen_ckeys: set[tuple[str, bool, str]] = set()
    unit_flip_counts: dict[Any, int] = {}
    run_unit_flip_deltas: dict[Any, int] = {}
    pc_sat_counts: dict[str, int] = {}
    pc_unsat_counts: dict[str, int] = {}
    coverage_corpus: list[dict[str, Any]] = []

    persisted_seen_units: set[Any] = set()
    persisted_flip_counts: dict[Any, int] = {}
    if branch_history is not None:
        if path_sensitive:
            persisted_seen_units = set(branch_history.seen_path_hashes)
            persisted_flip_counts = dict(branch_history.path_flip_counts)
        else:
            persisted_seen_units = set(branch_history.seen_ctx_edges)
            persisted_flip_counts = dict(branch_history.ctx_flip_counts)
        if not directed_mode:
            # Coverage mode resumes cumulative coverage directly from disk so repeated
            # coverage calls prioritize genuinely unexplored branches & contexts.
            seen_edges.update(branch_history.seen_edges)
            seen_ctx_edges.update(branch_history.seen_ctx_edges)
            seen_branch_units.update(persisted_seen_units)
            unit_flip_counts.update(persisted_flip_counts)
            if not explicit_stdin and not buffer_mode and branch_history.corpus_hex:
                for prev_hex in branch_history.corpus_hex[-8:]:
                    try:
                        prev_bytes = bytes.fromhex(prev_hex)
                    except ValueError:
                        continue
                    if prev_bytes and prev_bytes not in seen_inputs:
                        seen_inputs.add(prev_bytes)
                        seq += 1
                        heapq.heappush(
                            explore_frontier,
                            (0, 0, seq, _FrontierItem(data=prev_bytes, depth=0)),
                        )

    def _persist_branch_history() -> None:
        if branch_history is None:
            return
        corpus_hex_new = [
            entry["input_hex"]
            for entry in coverage_corpus
            if isinstance(entry.get("input_hex"), str)
        ]
        if path_sensitive:
            branch_history.merge_and_save(
                edges=seen_edges,
                ctx_edges=seen_ctx_edges,
                path_hashes=seen_branch_units,
                path_flips=run_unit_flip_deltas,
                new_corpus_hex=corpus_hex_new,
            )
        else:
            branch_history.merge_and_save(
                edges=seen_edges,
                ctx_edges=seen_ctx_edges,
                ctx_flips=run_unit_flip_deltas,
                new_corpus_hex=corpus_hex_new,
            )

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
    best_cfg_dist = cfg_inf
    best_item_depth = -1
    dynamic_icalls_added = 0
    best_input = initial_item_data if initial_item_data else seed_bytes
    seen_app_constraints = False
    last_buffer_address: str | None = None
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
        elif explore_frontier and not last_merged_progress:
            if not directed_mode:
                use_explore = stagnant_iters >= 1 or (iterations >= 2 and iterations % 2 == 0)
            else:
                use_explore = (
                    stagnant_iters >= (4 if cfg_gradient_active and best_cfg_dist < cfg_inf else 2)
                    or (
                        iterations >= 4
                        and iterations % 4 == 0
                        and not last_grew_best
                        and not (cfg_gradient_active and best_cfg_dist < cfg_inf and stagnant_iters < 4)
                    )
                )

        if use_explore:
            _, _, _, item = heapq.heappop(explore_frontier)
            explore_pops += 1
            stagnant_iters = 0
        else:
            _, _, item = heapq.heappop(frontier)
        iterations += 1

        _start_target(session, target, target_args, cwd)
        remaining = max(0.5, time_budget_s - (time.monotonic() - t0))
        run_timeout = min(step_timeout, remaining)
        sym_offset_base = 0
        if buffer_mode and symbolize_at_addr is not None:
            if send_buffer_mode_stdin:
                session.write_stdin(seed_bytes, symbolic=False)
            _safe_close_stdin(session)
            try:
                pre_resp = session.break_at_addresses([symbolize_at_addr], timeout=run_timeout)
                pre_res = _unwrap_result(pre_resp)
                if not bool(pre_res.get("matched", False)):
                    stop_reason = "symbolize_at_address_not_reached"
                    last_stop_reason = stop_reason
                    last_state = _unwrap_state(pre_resp)
                    break
            except Exception as exc:
                stop_reason = "symbolize_at_address_not_reached"
                last_stop_reason = type(exc).__name__
                last_stop_error = str(exc)
                break
            buf_addr_int = _resolve_buffer_address(session, sym_buf_literal_addr, sym_buf_reg_expr)
            last_buffer_address = hex(buf_addr_int)
            if not item.data:
                live_buf = _read_guest_bytes(session, buf_addr_int, sym_buf_len)
                item = _FrontierItem(
                    data=live_buf,
                    depth=item.depth,
                    locked_keys=item.locked_keys,
                    start_idx=item.start_idx,
                    continuation_count=item.continuation_count,
                )
                seen_inputs.add(live_buf)
                best_input = live_buf
            else:
                session.write_memory(last_buffer_address, item.data)
            sym_resp = _unwrap_result(session.symbolize_memory(last_buffer_address, len(item.data)))
            try:
                sym_offset_base = _parse_int(sym_resp.get("base_offset", 0))
            except ValueError:
                sym_offset_base = 0
        else:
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
            if all_breakpoints:
                brk_resp = session.break_at_addresses(all_breakpoints, timeout=run_timeout)
                brk_res = _unwrap_result(brk_resp)
                last_state = _unwrap_state(brk_resp)
                matched = bool(brk_res.get("matched", False))
                raw_matched = brk_res.get("matched_address")
                if raw_matched is not None:
                    matched_int, matched_address = _normalize_address(raw_matched)
                if matched and matched_int is not None and matched_int in target_addr_ints:
                    if persistent_cfg is not None:
                        dynamic_icalls_added += persistent_cfg.merge_indirect_edges(
                            _safe_get_indirect_edges(session)
                        )
                    _persist_branch_history()
                    _cache_best_input(session, target, item.data)
                    success_payload: dict[str, Any] = {
                        "ok": True,
                        "mode": mode,
                        "branch_policy": branch_policy,
                        "reached": True,
                        "matched_address": matched_address,
                        "input_hex": item.data.hex(),
                        "input_utf8": item.data.decode("utf-8", errors="replace"),
                        "input_length": len(item.data),
                        "state": last_state or _safe_get_state(session),
                        "stats": {
                            "mode": mode,
                            "branch_policy": branch_policy,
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
                            "unique_contexts": len(seen_ctx_edges),
                            "unique_branch_units": len(seen_branch_units),
                            "persisted_edges": len(branch_history.seen_edges) if branch_history else len(seen_edges),
                            "persisted_contexts": len(branch_history.seen_ctx_edges) if branch_history else len(seen_ctx_edges),
                            "persisted_paths": len(branch_history.seen_path_hashes) if branch_history else (len(seen_branch_units) if path_sensitive else 0),
                            "saturated_runs": saturated_runs,
                            "filtered_library_constraints": filtered_library_constraints,
                            "filtered_tautology_constraints": filtered_tautology_constraints,
                            "filtered_duplicate_labels": filtered_duplicate_labels,
                            "lib_fallback_runs": lib_fallback_runs,
                            "unsat_pc_skips": unsat_pc_skips,
                            "explore_pops": explore_pops,
                            "best_cfg_dist": best_cfg_dist if best_cfg_dist < cfg_inf else None,
                            "max_constraint_depth": max_constraint_depth,
                            "dynamic_icalls_added": dynamic_icalls_added,
                            "elapsed_s": round(time.monotonic() - t0, 3),
                        },
                    }
                    if buffer_mode:
                        success_payload["symbolize_mode"] = "memory_buffer"
                        success_payload["buffer_address"] = last_buffer_address
                        success_payload["solved_buffer_hex"] = item.data.hex()
                    return success_payload
                if matched and matched_int is not None and matched_int in avoid_addr_ints:
                    last_stop_reason = "avoid_address"
                else:
                    last_stop_reason = "not_matched"
            elif callable(getattr(session, "advance", None)):
                adv_resp = session.advance("continue", timeout=run_timeout)
                adv_res = _unwrap_result(adv_resp)
                last_state = _unwrap_state(adv_resp)
                if adv_res.get("timed_out"):
                    last_stop_reason = "Timeout"
                    timeouts += 1
                else:
                    last_stop_reason = str(adv_res.get("stop_reason") or "exited")
            else:
                brk_resp = session.break_at_addresses(["0x0"], timeout=run_timeout)
                last_state = _unwrap_state(brk_resp)
                last_stop_reason = "exited"
        except Exception as exc:
            last_stop_reason = type(exc).__name__
            last_stop_error = str(exc)
            if "Timeout" in last_stop_reason:
                timeouts += 1

        # Enrich the persistent binary CFG with any newly observed SymFit icall/ijmp targets.
        if persistent_cfg is not None:
            added_now = persistent_cfg.merge_indirect_edges(_safe_get_indirect_edges(session))
            if added_now > 0:
                dynamic_icalls_added += added_now
                (
                    cfg_fn_list,
                    cfg_dist_map,
                    cfg_max_dist,
                    cfg_edge_dist,
                    cfg_gradient_active,
                    cfg_edge_max,
                ) = _compute_cfg_state(target_addr_ints)

        if solves >= max_solves:
            continue

        timed_out = "Timeout" in last_stop_reason
        raw_constraints = _safe_get_constraints(session, constraint_limit)
        raw_depth_here = len(raw_constraints)
        is_saturated = raw_depth_here >= constraint_limit

        app_constraints, lib_constraints, dup_labels, tautologies = _classify_constraints(
            raw_constraints, ref_addr_ints
        )
        # If shared-library branches filled the tail window and starved app constraints,
        # automatically widen to _MAX_CONSTRAINT_LIMIT so earlier app branches stay visible.
        if (
            is_saturated
            and len(app_constraints) <= 4
            and len(lib_constraints) > len(app_constraints)
            and constraint_limit < _MAX_CONSTRAINT_LIMIT
        ):
            raw_constraints = _safe_get_constraints(session, _MAX_CONSTRAINT_LIMIT)
            raw_depth_here = len(raw_constraints)
            is_saturated = raw_depth_here >= _MAX_CONSTRAINT_LIMIT
            app_constraints, lib_constraints, dup_labels, tautologies = _classify_constraints(
                raw_constraints, ref_addr_ints
            )
        if is_saturated:
            saturated_runs += 1
        filtered_duplicate_labels += dup_labels
        filtered_tautology_constraints += tautologies

        used_lib_primary = False
        if app_constraints:
            seen_app_constraints = True
            constraints = app_constraints
            filtered_library_constraints += len(lib_constraints)
        elif lib_constraints:
            if seen_app_constraints and (frontier or explore_frontier):
                # A mutation broke outer library parsing before reaching app code;
                # skip library-only expansion while valid app-reaching items remain.
                filtered_library_constraints += len(lib_constraints)
                continue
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
        ctx_norms: list[str] = []
        pc_cfg_dists: list[int] = []
        flip_cfg_dists: list[int] = []
        taken_cfg_dists: list[int] = []
        takens: list[bool] = []
        ckeys: list[tuple[str, bool, str]] = []
        for pos_idx, constraint in enumerate(constraints):
            raw_pc = constraint.get("pc", "")
            pc_int_val: int | None = None
            try:
                pc_int_val, pc_norm = _normalize_address(raw_pc)
            except ValueError:
                pc_norm = str(raw_pc)
            taken = bool(constraint.get("taken", False))
            ctx_norm = _normalize_context(constraint.get("context"))
            pc_norms.append(pc_norm)
            ctx_norms.append(ctx_norm)
            if cfg_gradient_active:
                d_val = _cfg_pc_distance(pc_int_val, cfg_fn_list, cfg_dist_map)
                pc_cfg_dists.append(d_val if d_val is not None else cfg_inf)
                fd_val = cfg_edge_dist.get((pc_int_val, not taken)) if pc_int_val is not None else None
                td_val = cfg_edge_dist.get((pc_int_val, taken)) if pc_int_val is not None else None
                if fd_val is None and td_val is None and d_val is not None:
                    fd_val = d_val * 1000
                flip_cfg_dists.append(fd_val if fd_val is not None else cfg_inf)
                taken_cfg_dists.append(td_val if td_val is not None else cfg_inf)
            else:
                pc_cfg_dists.append(cfg_inf)
                flip_cfg_dists.append(cfg_inf)
                taken_cfg_dists.append(cfg_inf)
            takens.append(taken)
            ckeys.append(_constraint_key(constraint, trace_pos=depth_here - pos_idx))

        # Build full symbolic branch trace prefixes (oldest -> newest) when path-sensitive.
        full_prefixes: list[tuple[tuple[str, bool], ...]] = [()] * depth_here
        if path_sensitive and depth_here > 0:
            running_prefix: tuple[tuple[str, bool], ...] = ()
            for pos_idx in range(depth_here - 1, -1, -1):
                full_prefixes[pos_idx] = running_prefix
                running_prefix = running_prefix + ((pc_norms[pos_idx], takens[pos_idx]),)

        ctx_edges = [(pc_norms[i], takens[i], ctx_norms[i]) for i in range(depth_here)]
        if path_sensitive:
            branch_units: list[Any] = [
                hash_path_branch(full_prefixes[i], pc_norms[i], takens[i])
                for i in range(depth_here)
            ]
            opp_branch_units: list[Any] = [
                hash_path_branch(full_prefixes[i], pc_norms[i], not takens[i])
                for i in range(depth_here)
            ]
        else:
            branch_units = list(ctx_edges)
            opp_branch_units = [
                (pc_norms[i], not takens[i], ctx_norms[i]) for i in range(depth_here)
            ]

        run_edges = set(zip(pc_norms, takens))
        run_ctx_edges = set(ctx_edges)
        run_branch_units = set(branch_units)
        run_ckeys = set(ckeys)
        unique_edges_here = len(run_edges)
        unique_units_here = len(run_branch_units)
        new_edges = sum(1 for edge in run_edges if edge not in seen_edges)
        new_ctx_edges = sum(1 for ce in run_ctx_edges if ce not in seen_ctx_edges)
        unit_unseen = [u not in seen_branch_units for u in branch_units]
        new_units = sum(1 for u in run_branch_units if u not in seen_branch_units)
        ckey_unseen = [ck not in seen_ckeys for ck in ckeys]
        new_ckeys = sum(1 for ck in run_ckeys if ck not in seen_ckeys)
        seen_edges.update(run_edges)
        seen_ctx_edges.update(run_ctx_edges)
        seen_branch_units.update(run_branch_units)
        seen_ckeys.update(run_ckeys)

        if not directed_mode and (new_edges > 0 or new_ctx_edges > 0 or new_units > 0 or iterations == 1):
            if len(coverage_corpus) < _MAX_COVERAGE_CORPUS:
                coverage_corpus.append(
                    {
                        "input_hex": item.data.hex(),
                        "input_length": len(item.data),
                        "new_edges": new_edges,
                        "new_contexts": new_ctx_edges,
                        "new_branch_units": new_units,
                    }
                )

        trace_min_cfg_dist = min(pc_cfg_dists) if pc_cfg_dists else cfg_inf
        improved_cfg_dist = cfg_gradient_active and trace_min_cfg_dist < best_cfg_dist
        if improved_cfg_dist:
            best_cfg_dist = trace_min_cfg_dist

        grew_depth = depth_here > max_constraint_depth
        grew_unique_edges = unique_edges_here > best_unique_edges
        has_cfg_dist_here = cfg_gradient_active and trace_min_cfg_dist < cfg_inf
        distinct_cfg_dists = len({d for d in pc_cfg_dists if d < cfg_inf}) if has_cfg_dist_here else 0
        has_edge_gradient = cfg_gradient_active and len({d for d in flip_cfg_dists if d < cfg_inf}) >= 2
        cfg_active_here = distinct_cfg_dists >= 2 or has_edge_gradient
        grew_state_depth = (
            grew_depth
            and not is_saturated
            and (
                (path_sensitive and new_units > 0 and bool(unit_unseen) and unit_unseen[0])
                or (
                    not path_sensitive
                    and directed_mode
                    and new_ckeys > 0
                    and bool(ckey_unseen)
                    and ckey_unseen[0]
                    and not (cfg_max_dist >= 3 or len(cfg_edge_dist) >= 100)
                )
            )
        )
        last_grew_best = (
            improved_cfg_dist
            or grew_unique_edges
            or (grew_depth and (new_edges > 0 or new_units > 0))
            or grew_state_depth
            or (is_saturated and (new_edges > 0 or new_units > 0))
        )
        if improved_cfg_dist or new_edges > 0 or new_ctx_edges > 0 or grew_unique_edges:
            stagnant_iters = 0
        elif grew_state_depth:
            # Allow forward state-machine progress without completely starving explore_frontier.
            stagnant_iters = 0 if (path_sensitive or iterations % 6 != 0) else stagnant_iters + 1
        else:
            stagnant_iters += 1
        is_better_best = False
        if improved_cfg_dist:
            is_better_best = True
        elif unique_edges_here > best_unique_edges:
            is_better_best = True
        elif unique_edges_here == best_unique_edges and depth_here > best_depth:
            is_better_best = True
        elif unique_edges_here == best_unique_edges and depth_here == best_depth and depth_here > 0:
            if new_edges > 0 or new_units > 0 or new_ckeys > 0 or item.depth > best_item_depth:
                is_better_best = True
        if is_better_best:
            best_unique_edges = max(best_unique_edges, unique_edges_here)
            best_depth = max(best_depth, depth_here)
            best_item_depth = item.depth
            max_constraint_depth = max(max_constraint_depth, depth_here)
            best_input = item.data
            best_constraints = [_compact_constraint(c) for c in constraints[:8]]
        elif depth_here > max_constraint_depth:
            max_constraint_depth = depth_here

        novelty_bonus = (
            (2500 if (new_units > 0 and not directed_mode) else (2000 if (new_edges > 0 or new_ctx_edges > 0) else 0))
            + min(max(new_edges, new_ctx_edges), 20) * 100
            + (1200 if grew_state_depth else (200 if (new_units > 0 or new_ckeys > 0) else 0))
        )
        # When a shorter branch uncovers brand-new edges/contexts (or a deeper path-sensitive
        # trace reaches a new record depth), let its immediate child compete with prior plateaus.
        if (new_edges > 0 or new_ctx_edges > 0 or grew_state_depth) and unique_edges_here < best_unique_edges:
            novelty_bonus += (best_unique_edges - unique_edges_here) * 1000
        if new_edges == 0 and new_units == 0 and new_ckeys == 0:
            stagnation_penalty = 1200
        elif new_edges == 0 and new_ctx_edges == 0 and not grew_state_depth:
            stagnation_penalty = 600
        else:
            stagnation_penalty = 0
        trace_progress_score = unique_edges_here * 1000 + min(depth_here, 64) * 10

        # On strictly forward-advancing directed runs, flip only the newest unlocked branch and
        # defer older branches to a low-priority continuation to avoid wasting solves.
        # In coverage mode, keep full max_flips_per_run to fan out across sibling branches.
        if (
            directed_mode
            and item.start_idx == 0
            and (not cfg_active_here or grew_state_depth)
            and (
                grew_unique_edges
                or (grew_depth and (new_edges > 0 or new_ctx_edges > 0))
                or grew_state_depth
                or (is_saturated and (new_edges > 0 or new_ctx_edges > 0))
            )
        ):
            run_flip_budget = 1
        else:
            run_flip_budget = max_flips_per_run

        # Candidate ordering within the scan window:
        # - context_sensitive: Pass 1 picks one unlocked constraint per distinct (pc, taken, context),
        #   preferring unseen opposite (pc, not taken, context), closest CFG edge distance (directed),
        #   and least-flipped context edges; Pass 2 fills any remaining budget in recency order.
        # - path_sensitive: every unlocked constraint along a distinct symbolic prefix enters Pass 1,
        #   preferring unseen opposite path branches and closest CFG edge distance (directed).
        if run_flip_budget == 1 and (not cfg_active_here or grew_state_depth):
            ordered_indices = list(range(item.start_idx, depth_here))
        elif path_sensitive:
            pass1 = [
                idx for idx in range(item.start_idx, depth_here)
                if ckeys[idx] not in item.locked_keys
            ]
            pass1.sort(
                key=lambda i: (
                    1 if (pc_unsat_counts.get(pc_norms[i], 0) > 0 and pc_sat_counts.get(pc_norms[i], 0) == 0) else 0,
                    1 if opp_branch_units[i] in seen_branch_units else 0,
                    flip_cfg_dists[i] if (directed_mode and cfg_active_here) else 0,
                    1 if opp_branch_units[i] in persisted_seen_units else 0,
                    i,
                )
            )
            ordered_indices = pass1
        else:
            pass1 = []
            pass2: list[int] = []
            ctx_best_idx: dict[tuple[str, bool, str], int] = {}
            for idx in range(item.start_idx, depth_here):
                if ckeys[idx] in item.locked_keys:
                    continue
                ce = ctx_edges[idx]
                prefer_earliest = (
                    directed_mode
                    and cfg_active_here
                    and flip_cfg_dists[idx] < taken_cfg_dists[idx]
                    and opp_branch_units[idx] not in seen_branch_units
                )
                if ce not in ctx_best_idx:
                    ctx_best_idx[ce] = idx
                elif prefer_earliest:
                    # Larger idx is earlier in execution order (exits self-loops on iter 1).
                    ctx_best_idx[ce] = idx
            chosen_pass1 = set(ctx_best_idx.values())
            for idx in range(item.start_idx, depth_here):
                if idx in chosen_pass1:
                    pass1.append(idx)
                else:
                    pass2.append(idx)
            pass1.sort(
                key=lambda i: (
                    1 if (pc_unsat_counts.get(pc_norms[i], 0) > 0 and pc_sat_counts.get(pc_norms[i], 0) == 0) else 0,
                    1 if opp_branch_units[i] in seen_branch_units else 0,
                    flip_cfg_dists[i] if (directed_mode and cfg_active_here) else 0,
                    1 if opp_branch_units[i] in persisted_seen_units else 0,
                    unit_flip_counts.get(opp_branch_units[i], 0) + persisted_flip_counts.get(opp_branch_units[i], 0),
                    i,
                )
            )
            if (
                directed_mode
                and item.start_idx == 0
                and cfg_active_here
                and pass1
                and opp_branch_units[pass1[0]] not in seen_branch_units
                and flip_cfg_dists[pass1[0]] < cfg_inf
                and flip_cfg_dists[pass1[0]] < best_cfg_dist * 1000
            ):
                run_flip_budget = 1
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
            opp_unit = opp_branch_units[idx]
            if ckey in item.locked_keys:
                continue
            if (
                pc_sat_counts.get(pc_norm, 0) == 0
                and pc_unsat_counts.get(pc_norm, 0) >= _UNSAT_PC_CIRCUIT_BREAKER
            ):
                unsat_pc_skips += 1
                continue

            if path_sensitive:
                solve_key: Any = (full_prefixes[idx], ckey)
            else:
                # Bound prefix_sig to a local window + calling context so sliding-window
                # truncation at constraint_limit does not invalidate cached solves.
                prefix_end = min(depth_here, idx + 1 + _PREFIX_SIG_WINDOW)
                prefix_sig = tuple(
                    (pc_norms[j], takens[j]) for j in range(prefix_end - 1, idx, -1)
                )
                solve_key = (prefix_sig, ctx_norms[idx], ckey)

            expr_is_dynamic = "..." in ckey[2] or "load" in ckey[2]
            if not expr_is_dynamic and solve_key in solved_cache:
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
                    if not expr_is_dynamic:
                        solved_cache[solve_key] = None
                    continue

                solve_res = _unwrap_result(solve_resp)
                if solve_res.get("status") != "sat":
                    unsat_solves += 1
                    pc_unsat_counts[pc_norm] = pc_unsat_counts.get(pc_norm, 0) + 1
                    if not expr_is_dynamic:
                        solved_cache[solve_key] = None
                    continue

                sat_solves += 1
                pc_sat_counts[pc_norm] = pc_sat_counts.get(pc_norm, 0) + 1
                assignments = solve_res.get("assignments")
                if not expr_is_dynamic:
                    solved_cache[solve_key] = assignments

            candidate = _apply_assignments(
                item.data,
                assignments,
                fill_byte=fill_byte,
                offset_base=sym_offset_base,
                fixed_length=buffer_mode,
            )
            if candidate in seen_inputs:
                continue

            seen_inputs.add(candidate)
            flips_this_run += 1
            unit_flip_counts[opp_unit] = unit_flip_counts.get(opp_unit, 0) + 1
            run_unit_flip_deltas[opp_unit] = run_unit_flip_deltas.get(opp_unit, 0) + 1
            seq += 1
            flipped_lock = (ckey[0], not ckey[1], ckey[2])
            child_locked = item.locked_keys | {flipped_lock}
            opp_unseen = opp_unit not in seen_branch_units
            state_advance = grew_state_depth and idx == 0 and (
                unit_unseen[idx] if path_sensitive else ckey_unseen[idx]
            )
            run_flips.append((_changed_offsets(item.data, candidate), flipped_lock, opp_unseen))
            diversity_penalty = (
                0
                if (state_advance or path_sensitive)
                else min(unit_flip_counts[opp_unit] - 1, 20) * 120
            )
            opposite_unseen_bonus = 1500 if opp_unseen else (1500 if state_advance else 0)
            # When an explore continuation opens a shallower branch, lift its
            # children above the current deep plateau so they actually execute.
            explore_boost = (
                max(0, (best_unique_edges - unique_edges_here) * 1000 + stagnation_penalty + 2500)
                if use_explore
                else 0
            )
            if directed_mode and cfg_active_here and flip_cfg_dists[idx] < cfg_inf:
                if opp_unseen:
                    cfg_bonus = (
                        max(0, cfg_edge_max - flip_cfg_dists[idx]) * 10
                        + (6000 if flip_cfg_dists[idx] < taken_cfg_dists[idx] else 0)
                    )
                elif flip_cfg_dists[idx] < taken_cfg_dists[idx]:
                    cfg_bonus = max(0, cfg_edge_max - flip_cfg_dists[idx]) * 4
                else:
                    cfg_bonus = 0
            else:
                cfg_bonus = 0
            if not directed_mode:
                depth_term = -(item.depth + 1) * 100
            elif path_sensitive:
                depth_term = (item.depth + 1) * 60
            else:
                depth_term = (item.depth + 1) * 20
            priority = -(
                cfg_bonus
                + trace_progress_score
                + novelty_bonus
                + opposite_unseen_bonus
                + explore_boost
                + depth_term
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

                candidate = _apply_assignments(
                item.data,
                assignments,
                fill_byte=fill_byte,
                offset_base=sym_offset_base,
                fixed_length=buffer_mode,
            )
                if candidate in seen_inputs:
                    continue
                seen_inputs.add(candidate)
                flips_this_run += 1
                l_ctx = _normalize_context(l_constraint.get("context"))
                l_opp_unit = (l_pc, not l_ckey[1], l_ctx)
                unit_flip_counts[l_opp_unit] = unit_flip_counts.get(l_opp_unit, 0) + 1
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

    _persist_branch_history()
    _cache_best_input(session, target, best_input)
    result_payload: dict[str, Any] = {
        "ok": True,
        "mode": mode,
        "branch_policy": branch_policy,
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
            "mode": mode,
            "branch_policy": branch_policy,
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
            "unique_contexts": len(seen_ctx_edges),
            "unique_branch_units": len(seen_branch_units),
            "persisted_edges": len(branch_history.seen_edges) if branch_history else len(seen_edges),
            "persisted_contexts": len(branch_history.seen_ctx_edges) if branch_history else len(seen_ctx_edges),
            "persisted_paths": len(branch_history.seen_path_hashes) if branch_history else (len(seen_branch_units) if path_sensitive else 0),
            "saturated_runs": saturated_runs,
            "filtered_library_constraints": filtered_library_constraints,
            "filtered_tautology_constraints": filtered_tautology_constraints,
            "filtered_duplicate_labels": filtered_duplicate_labels,
            "lib_fallback_runs": lib_fallback_runs,
            "unsat_pc_skips": unsat_pc_skips,
            "remaining_frontier": len(frontier) + len(explore_frontier),
            "explore_pops": explore_pops,
            "best_cfg_dist": best_cfg_dist if best_cfg_dist < cfg_inf else None,
            "max_constraint_depth": max_constraint_depth,
            "dynamic_icalls_added": dynamic_icalls_added,
            "elapsed_s": round(time.monotonic() - t0, 3),
        },
    }
    if directed_mode:
        result_payload["reached"] = False
    else:
        result_payload["corpus"] = coverage_corpus
    if buffer_mode:
        result_payload["symbolize_mode"] = "memory_buffer"
        result_payload["buffer_address"] = last_buffer_address
        result_payload["best_buffer_hex"] = best_input.hex()
    hint = _compute_workflow_hint(
        "concolic_search", result_payload, constraint_limit=constraint_limit
    )
    if hint:
        result_payload["hint"] = hint
    return result_payload


concolic_search = _run_concolic_search
probe_target = _run_probe_target
_run_probe_stdin = _run_probe_target
probe_stdin = _run_probe_target

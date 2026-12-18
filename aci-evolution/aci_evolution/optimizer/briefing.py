from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Sequence


MAX_INPUT_LOG_BYTES = 32 * 1024 * 1024
MAX_BRIEFING_BYTES = 32 * 1024
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_.-]{1,48}$")


def summarize_trajectories(run_dirs: Sequence[Path], output_path: Path) -> dict[str, Any]:
    """Build a bounded, answer-free development briefing from selected run records."""
    operation_counts: Counter[str] = Counter()
    error_counts: Counter[str] = Counter()
    pairs: Counter[tuple[str, str]] = Counter()
    ext_outcomes: Counter[tuple[str, str, str]] = Counter()
    cases: list[dict[str, Any]] = []
    examples: list[dict[str, Any]] = []

    for ordinal, run_dir in enumerate(run_dirs, start=1):
        run_result = _read_json(run_dir / "run-result.json")
        evaluation = _read_json(run_dir / "evaluation.json", required=False) or {}
        mcp_events = _read_api_log(run_dir / "dynamiq.jsonl")
        script_log = evaluation.get("script_api_log")
        script_events = _read_api_log(Path(script_log)) if isinstance(script_log, str) else []
        events = mcp_events + script_events
        logs_observed = (run_dir / "dynamiq.jsonl").is_file() or (
            isinstance(script_log, str) and Path(script_log).is_file())
        operations = [event["operation"] for event in events if event.get("operation")]
        operation_counts.update(operations)
        pairs.update(zip(operations, operations[1:]))
        errors = [event for event in events if event.get("result_status") == "error"]
        error_counts.update(str(event.get("error_type") or "unknown") for event in errors)
        for event in events:
            if event.get("layer") == "aci_extension":
                op_name = str(event.get("operation") or "aci_unknown")[:48]
                rs = event.get("result_summary") if isinstance(event.get("result_summary"), dict) else {}
                reached = rs.get("reached")
                reached_tok = "true" if reached is True else ("false" if reached is False else "none")
                raw_stop = rs.get("stop_reason")
                stop_tok = str(raw_stop) if isinstance(raw_stop, str) and _SAFE_TOKEN.match(raw_stop) else "none"
                ext_outcomes[(op_name, reached_tok, stop_tok)] += 1
        shell_cmds, static_cmds = _harness_shell_counts(run_dir / "harness.jsonl")
        solve_calls = sum(1 for op in operations if op == "solve_path_constraint")
        constraint_calls = sum(1 for op in operations if op == "recent_path_constraints")
        cases.append({
            "case": f"dev_{ordinal:03d}",
            "run_status": run_result.get("status", "missing"),
            "grade_status": (evaluation.get("grade") or {}).get("status", "not_graded"),
            "dynamiq_used": bool(events) if logs_observed else None,
            "mcp_primitive_calls": len(mcp_events),
            "script_primitive_calls": len(script_events),
            "primitive_calls": len(events),
            "error_calls": len(errors),
            "solve_path_constraint_calls": solve_calls,
            "recent_path_constraints_calls": constraint_calls,
            "shell_command_count": shell_cmds,
            "static_disassembly_commands": static_cmds,
            "wall_time_s": run_result.get("wall_time_s"),
            "input_tokens": run_result.get("input_tokens"),
            "output_tokens": run_result.get("output_tokens"),
        })
        for event in errors[:2]:
            examples.append({
                "case": f"dev_{ordinal:03d}",
                "operation": event.get("operation"),
                "error_type": event.get("error_type"),
                "state_before": event.get("state_before"),
                "state_after": event.get("state_after"),
                "elapsed_ms": event.get("elapsed_ms"),
            })

    summary = {
        "total_cases": len(cases),
        "succeeded_cases": sum(1 for c in cases if c.get("grade_status") == "success"),
        "failed_or_timed_out_cases": sum(1 for c in cases if c.get("grade_status") != "success"),
        "timed_out_cases": sum(1 for c in cases if c.get("run_status") == "timeout"),
        "static_disassembly_fallback_cases": sum(1 for c in cases if (c.get("static_disassembly_commands") or 0) > 0),
        "total_solve_path_constraint_calls": sum(int(c.get("solve_path_constraint_calls") or 0) for c in cases),
    }
    briefing = {
        "schema_version": 1,
        "summary": summary,
        "cases": cases,
        "operation_counts": dict(sorted(operation_counts.items())),
        "error_counts": dict(sorted(error_counts.items())),
        "frequent_operation_pairs": [
            {"operations": list(pair), "count": count}
            for pair, count in sorted(pairs.items(), key=lambda item: (-item[1], item[0]))[:20]
        ],
        "extension_outcomes": [
            {"operation": op, "reached": reached, "stop_reason": reason, "count": count}
            for (op, reached, reason), count in sorted(ext_outcomes.items(), key=lambda item: (-item[1], item[0]))[:20]
        ],
        "error_examples": examples[:20],
        "data_policy": "No answer bytes, binary contents, task source, private task IDs, or raw tool arguments included.",
    }
    encoded = json.dumps(briefing, indent=2, sort_keys=True) + "\n"
    if len(encoded.encode("utf-8")) > MAX_BRIEFING_BYTES:
        briefing["error_examples"] = examples[:5]
        briefing["cases"] = cases[:200]
        briefing["truncated"] = True
        encoded = json.dumps(briefing, indent=2, sort_keys=True) + "\n"
    if len(encoded.encode("utf-8")) > MAX_BRIEFING_BYTES:
        raise ValueError("trajectory briefing exceeds its size limit")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(encoded)
    return briefing


def _read_json(path: Path, *, required: bool = True) -> dict[str, Any] | None:
    if not path.is_file():
        if required:
            raise FileNotFoundError(path)
        return None
    if path.stat().st_size > MAX_INPUT_LOG_BYTES:
        raise ValueError(f"run record exceeds input size limit: {path.name}")
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise ValueError(f"run record must be a JSON object: {path.name}")
    return data


def _read_api_log(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    if path.stat().st_size > MAX_INPUT_LOG_BYTES:
        raise ValueError(f"API log exceeds input size limit: {path.name}")
    events: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict):
                events.append(event)
    return events


_STATIC_DISASM_TOKENS = ("objdump", "readelf", "nm ", "strings ", "radare2", "r2 ", "gdb ")


def _harness_shell_counts(path: Path) -> tuple[int, int]:
    if not path.is_file():
        return 0, 0
    if path.stat().st_size > MAX_INPUT_LOG_BYTES:
        return 0, 0
    shell_cmds = static_cmds = 0
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            su = event.get("step_update")
            if isinstance(su, dict) and su.get("state") == "DONE" and su.get("tool_name") == "run_command":
                ti = su.get("tool_info")
                params = ti.get("parameters") if isinstance(ti, dict) else None
                cmd = str(params.get("CommandLine") if isinstance(params, dict) else "")
                shell_cmds += 1
                if any(tok in cmd for tok in _STATIC_DISASM_TOKENS):
                    static_cmds += 1
    return shell_cmds, static_cmds

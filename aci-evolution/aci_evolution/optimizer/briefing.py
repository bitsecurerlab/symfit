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
    ext_stats: dict[str, dict[str, int]] = {}
    large_args: dict[tuple[str, str], list[int]] = {}
    constraint_diag: dict[str, int] = {
        "total_constraints_inspected": 0,
        "shared_lib_pc_constraints": 0,
        "tautology_constraints": 0,
        "duplicate_label_in_trace_constraints": 0,
        "high_unsat_extension_calls": 0,
        "low_edge_yield_extension_calls": 0,
    }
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
        max_ext_arg_chars = 0
        for event in events:
            if event.get("operation") == "recent_path_constraints":
                rs = event.get("result_summary") if isinstance(event.get("result_summary"), dict) else {}
                res = rs.get("result") if isinstance(rs.get("result"), dict) else {}
                cons = res.get("constraints")
                if isinstance(cons, list):
                    seen_labels: set[str] = set()
                    for item in cons:
                        if not isinstance(item, dict):
                            continue
                        constraint_diag["total_constraints_inspected"] += 1
                        expr = item.get("expression")
                        if isinstance(expr, str) and expr.strip() in {"true", "false"}:
                            constraint_diag["tautology_constraints"] += 1
                        pc_raw = item.get("pc")
                        if isinstance(pc_raw, str):
                            try:
                                if int(pc_raw, 0) >= 0x4000000000:
                                    constraint_diag["shared_lib_pc_constraints"] += 1
                            except ValueError:
                                pass
                        lbl = item.get("label")
                        if isinstance(lbl, str) and lbl:
                            if lbl in seen_labels:
                                constraint_diag["duplicate_label_in_trace_constraints"] += 1
                            else:
                                seen_labels.add(lbl)
            if event.get("layer") == "aci_extension":
                op_name = str(event.get("operation") or "aci_unknown")[:48]
                rs = event.get("result_summary") if isinstance(event.get("result_summary"), dict) else {}
                reached = rs.get("reached")
                reached_tok = "true" if reached is True else ("false" if reached is False else "none")
                raw_stop = rs.get("stop_reason")
                stop_tok = str(raw_stop) if isinstance(raw_stop, str) and _SAFE_TOKEN.match(raw_stop) else "none"
                ext_outcomes[(op_name, reached_tok, stop_tok)] += 1
                raw_args = event.get("args")
                stats_obj = rs.get("stats") if isinstance(rs.get("stats"), dict) else {}
                agg = ext_stats.setdefault(op_name, {
                    "calls": 0,
                    "reached_count": 0,
                    "total_iterations": 0,
                    "total_solves": 0,
                    "total_unsat_solves": 0,
                    "max_constraint_depth_observed": 0,
                    "saturated_depth_calls": 0,
                })
                agg["calls"] += 1
                if reached is True:
                    agg["reached_count"] += 1
                if isinstance(stats_obj.get("iterations"), int):
                    agg["total_iterations"] += stats_obj["iterations"]
                if isinstance(stats_obj.get("solves"), int):
                    agg["total_solves"] += stats_obj["solves"]
                if isinstance(stats_obj.get("unsat_solves"), int):
                    agg["total_unsat_solves"] += stats_obj["unsat_solves"]
                if (isinstance(stats_obj.get("solves"), int) and stats_obj["solves"] >= 20
                        and isinstance(stats_obj.get("unsat_solves"), int)
                        and stats_obj["unsat_solves"] * 10 >= stats_obj["solves"] * 7):
                    constraint_diag["high_unsat_extension_calls"] += 1
                if (reached is False and isinstance(stats_obj.get("iterations"), int)
                        and stats_obj["iterations"] >= 20
                        and isinstance(stats_obj.get("unique_edges"), int)
                        and stats_obj["unique_edges"] < stats_obj["iterations"]):
                    constraint_diag["low_edge_yield_extension_calls"] += 1
                obs_depth = stats_obj.get("max_constraint_depth")
                if not isinstance(obs_depth, int):
                    obs_depth = rs.get("best_constraint_depth") if isinstance(rs.get("best_constraint_depth"), int) else 0
                if obs_depth > agg["max_constraint_depth_observed"]:
                    agg["max_constraint_depth_observed"] = obs_depth
                clim = raw_args.get("constraint_limit") if isinstance(raw_args, dict) else None
                eff_limit = clim if isinstance(clim, int) and clim > 0 else 64
                if reached is False and obs_depth >= eff_limit:
                    agg["saturated_depth_calls"] += 1
                if isinstance(raw_args, dict):
                    for param, val in raw_args.items():
                        if param == "args" or not isinstance(param, str) or not _SAFE_TOKEN.match(param):
                            continue
                        if isinstance(val, str):
                            vlen = len(val)
                            if vlen > max_ext_arg_chars:
                                max_ext_arg_chars = vlen
                            if vlen >= 64:
                                entry = large_args.setdefault((op_name, param), [0, 0])
                                entry[0] += 1
                                if vlen > entry[1]:
                                    entry[1] = vlen
        harness_metrics = _harness_metrics(run_dir / "harness.jsonl")
        shell_cmds = harness_metrics["shell_command_count"]
        static_cmds = harness_metrics["static_disassembly_commands"]
        llm_errors = harness_metrics["llm_error_steps"]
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
            "llm_error_steps": llm_errors,
            "max_extension_arg_chars": max_ext_arg_chars,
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
        "zero_api_call_timeouts": sum(
            1 for c in cases if c.get("run_status") == "timeout" and (c.get("primitive_calls") or 0) == 0
        ),
        "static_disassembly_fallback_cases": sum(1 for c in cases if (c.get("static_disassembly_commands") or 0) > 0),
        "total_solve_path_constraint_calls": sum(int(c.get("solve_path_constraint_calls") or 0) for c in cases),
        "total_llm_error_steps": sum(int(c.get("llm_error_steps") or 0) for c in cases),
        "cases_with_large_extension_args": sum(1 for c in cases if (c.get("max_extension_arg_chars") or 0) >= 128),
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
        "extension_stats": dict(sorted(ext_stats.items())),
        "constraint_diagnostics": dict(sorted(constraint_diag.items())),
        "large_arg_parameters": [
            {"operation": op, "parameter": param, "count": stats[0], "max_chars": stats[1]}
            for (op, param), stats in sorted(large_args.items(), key=lambda item: (-item[1][1], -item[1][0], item[0]))[:20]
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


def _harness_metrics(path: Path) -> dict[str, int]:
    metrics = {
        "shell_command_count": 0,
        "static_disassembly_commands": 0,
        "llm_error_steps": 0,
    }
    if not path.is_file():
        return metrics
    if path.stat().st_size > MAX_INPUT_LOG_BYTES:
        return metrics
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            su = event.get("step_update")
            if not isinstance(su, dict):
                continue
            if su.get("state") == "ERROR" and su.get("step_type") == "agent_response":
                metrics["llm_error_steps"] += 1
            elif su.get("state") == "DONE" and su.get("tool_name") == "run_command":
                ti = su.get("tool_info")
                params = ti.get("parameters") if isinstance(ti, dict) else None
                cmd = str(params.get("CommandLine") if isinstance(params, dict) else "")
                metrics["shell_command_count"] += 1
                if any(tok in cmd for tok in _STATIC_DISASM_TOKENS):
                    metrics["static_disassembly_commands"] += 1
    return metrics

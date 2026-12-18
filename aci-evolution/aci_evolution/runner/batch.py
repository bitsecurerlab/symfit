from __future__ import annotations

import concurrent.futures
import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Sequence

from .contracts import AgentHarness, RunResult, RunSpec, run_specification_fingerprint


GradeFunction = Callable[[Path, Path], dict[str, Any]]


def run_batch(specs: Sequence[RunSpec], *, harness: AgentHarness,
              public_tasks: dict[str, Path], grade: GradeFunction,
              max_runs: int, batch_path: Path,
              resume: bool = False, max_workers: int = 1) -> dict[str, Any]:
    """Run a bounded batch (sequential or parallel) and independently grade answers."""
    if max_runs < 1:
        raise ValueError("max_runs must be positive")
    if max_workers < 1:
        raise ValueError("max_workers must be positive")
    if len(specs) > max_runs:
        raise ValueError(f"batch has {len(specs)} runs; configured maximum is {max_runs}")
    run_ids = [spec.run_id for spec in specs]
    if len(run_ids) != len(set(run_ids)):
        raise ValueError("run_id values must be unique within a batch")
    missing_tasks = {spec.task_id for spec in specs} - set(public_tasks)
    if missing_tasks:
        raise ValueError(f"public task paths are missing for: {sorted(missing_tasks)}")

    def _run_one(spec: RunSpec) -> dict[str, Any]:
        public_task = public_tasks[spec.task_id]
        binary_hash = _public_binary_hash(public_task)
        manifest_hash = hashlib.sha256((public_task / "task.json").read_bytes()).hexdigest()
        fingerprint = run_specification_fingerprint(spec, binary_hash, manifest_hash)
        run_dir = spec.artifacts_dir / spec.run_id
        cached = run_dir / "evaluation.json"
        if run_dir.exists():
            if not resume:
                raise FileExistsError(f"run already exists: {spec.run_id}")
            if cached.is_file():
                record = json.loads(cached.read_text())
            else:
                record = _reconstruct_completed_run(spec, public_tasks[spec.task_id], grade)
                cached.write_text(json.dumps(record, indent=2) + "\n")
            if (record.get("run_id") != spec.run_id or record.get("task_id") != spec.task_id
                    or record.get("interface_hash") != spec.interface_hash
                    or record.get("model") != spec.model
                    or record.get("time_limit_s") != spec.time_limit_s
                    or record.get("token_budget") != spec.token_budget
                    or record.get("binary_sha256") != binary_hash
                    or record.get("run_specification_fingerprint") != fingerprint):
                raise ValueError(f"cached evaluation does not match this run specification: {spec.run_id}")
            return record
        result: RunResult = harness.run(spec)
        record: dict[str, Any] = {
            "run_id": result.run_id,
            "task_id": spec.task_id,
            "interface_hash": spec.interface_hash,
            "status": result.status,
            "wall_time_s": result.wall_time_s,
            "input_tokens": result.input_tokens,
            "output_tokens": result.output_tokens,
            "error": result.error,
            "artifact_paths": [str(path) for path in result.artifact_paths],
            "harness_log": str(result.harness_log),
            "api_log": str(result.api_log),
            "script_api_log": str(result.script_api_log) if result.script_api_log else None,
            "grade": None,
            "run_specification_fingerprint": fingerprint,
        }
        answer = spec.public_workspace / "answer" / "input.bin"
        record["model"] = spec.model
        record["time_limit_s"] = spec.time_limit_s
        record["token_budget"] = spec.token_budget
        record["binary_sha256"] = binary_hash
        record["task_manifest_sha256"] = manifest_hash
        mcp_calls, mcp_errors, mcp_active = _api_call_counts(result.api_log)
        script_calls, script_errors, script_active = _api_call_counts(result.script_api_log)
        transport_errors = _harness_mcp_transport_errors(result.harness_log)
        total_calls, total_errors, dynamiq_used = _combine_api_counts(
            mcp_calls, mcp_errors, script_calls, script_errors,
            mcp_active=mcp_active, script_active=script_active,
            transport_errors=transport_errors)
        record["mcp_api_call_count"] = mcp_calls
        record["mcp_api_error_count"] = mcp_errors
        record["mcp_transport_error_count"] = transport_errors
        record["script_api_call_count"] = script_calls
        record["script_api_error_count"] = script_errors
        record["api_call_count"] = total_calls
        record["api_error_count"] = total_errors
        record["dynamiq_used"] = dynamiq_used
        if answer.is_file():
            record["grade"] = grade(public_tasks[spec.task_id], answer)
        else:
            record["artifact_status"] = "missing"
        (result.harness_log.parent / "evaluation.json").write_text(
            json.dumps(record, indent=2) + "\n")
        return record

    workers = min(max_workers, len(specs)) if specs else 1
    if workers <= 1:
        records = [_run_one(spec) for spec in specs]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_run_one, spec) for spec in specs]
            records = [future.result() for future in futures]

    batch = {"schema_version": 1, "max_runs": max_runs, "max_workers": max_workers, "runs": records}
    batch_path.parent.mkdir(parents=True, exist_ok=True)
    batch_path.write_text(json.dumps(batch, indent=2) + "\n")
    return batch


def _combine_api_counts(mcp_calls: int | None, mcp_errors: int | None,
                        script_calls: int | None,
                        script_errors: int | None,
                        *, mcp_active: int | None = None,
                        script_active: int | None = None,
                        transport_errors: int = 0) -> tuple[int | None, int | None, bool | None]:
    if mcp_calls is None and script_calls is None:
        return None, None, None
    total_calls = (mcp_calls or 0) + (script_calls or 0)
    total_errors = (mcp_errors or 0) + (script_errors or 0) + transport_errors
    active_calls = (
        (mcp_active if mcp_active is not None else (mcp_calls or 0))
        + (script_active if script_active is not None else (script_calls or 0))
    )
    return total_calls, total_errors, active_calls > 0


def _api_call_counts(path: Path | None) -> tuple[int | None, int | None, int | None]:
    if path is None or not path.is_file():
        return None, None, None
    calls = errors = active = 0
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict) and event.get("parent_call_id") is None:
                calls += 1
                errors += event.get("result_status") == "error"
                if event.get("operation") != "close":
                    active += 1
    return calls, errors, active


_MCP_TRANSPORT_MARKERS = (
    "connection closed",
    "failed to load",
    "transport closed",
    "broken pipe",
    "calling \"tools/call\": eof",
)


def _harness_mcp_transport_errors(path: Path | None) -> int:
    if path is None or not path.is_file():
        return 0
    count = 0
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            su = event.get("step_update")
            if isinstance(su, dict) and su.get("state") == "ERROR" and su.get("tool_name") == "call_mcp_tool":
                ti = su.get("tool_info")
                err = ti.get("error") if isinstance(ti, dict) else None
                msg = str(err.get("message") if isinstance(err, dict) else err or "").lower()
                if any(marker in msg for marker in _MCP_TRANSPORT_MARKERS):
                    count += 1
    return count


def _public_binary_hash(public_task: Path) -> str:
    manifest = json.loads((public_task / "task.json").read_text())
    binary_name = manifest.get("binary")
    if not isinstance(binary_name, str) or Path(binary_name).name != binary_name:
        raise ValueError("public task manifest must name a local binary")
    binary = public_task / binary_name
    if not binary.is_file() or binary.is_symlink():
        raise ValueError("public task binary is missing or is not a regular file")
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    if manifest.get("binary_sha256") != digest:
        raise ValueError("public task binary hash does not match its manifest")
    return digest


def _reconstruct_completed_run(spec: RunSpec, public_task: Path,
                               grade: GradeFunction) -> dict[str, Any]:
    run_dir = spec.artifacts_dir / spec.run_id
    result_path = run_dir / "run-result.json"
    if not result_path.is_file():
        raise FileExistsError(f"interrupted run has no completion record: {spec.run_id}")
    result = json.loads(result_path.read_text())
    binary_hash = _public_binary_hash(public_task)
    manifest_hash = hashlib.sha256((public_task / "task.json").read_bytes()).hexdigest()
    fingerprint = run_specification_fingerprint(spec, binary_hash, manifest_hash)
    if (result.get("run_id") != spec.run_id or result.get("task_id") != spec.task_id
            or result.get("interface_hash") != spec.interface_hash
            or result.get("model") != spec.model
            or result.get("configured_time_limit_s") != spec.time_limit_s
            or result.get("configured_token_budget") != spec.token_budget
            or result.get("binary_sha256") != binary_hash
            or result.get("run_specification_fingerprint") != fingerprint):
        raise ValueError(f"run completion record does not match its specification: {spec.run_id}")
    manifest = json.loads((public_task / "task.json").read_text())
    answer = spec.public_workspace / "answer" / "input.bin"
    api_log = run_dir / "dynamiq.jsonl"
    script_log = run_dir / "dynamiq-script.jsonl"
    harness_log = run_dir / "harness.jsonl"
    mcp_calls, mcp_errors, mcp_active = _api_call_counts(api_log)
    script_calls, script_errors, script_active = _api_call_counts(script_log)
    transport_errors = _harness_mcp_transport_errors(harness_log)
    total_calls, total_errors, dynamiq_used = _combine_api_counts(
        mcp_calls, mcp_errors, script_calls, script_errors,
        mcp_active=mcp_active, script_active=script_active,
        transport_errors=transport_errors)
    record: dict[str, Any] = {
        "run_id": spec.run_id,
        "task_id": spec.task_id,
        "interface_hash": spec.interface_hash,
        "status": result.get("status"),
        "wall_time_s": result.get("wall_time_s"),
        "input_tokens": result.get("input_tokens"),
        "output_tokens": result.get("output_tokens"),
        "error": result.get("error"),
        "artifact_paths": [str(answer)] if answer.is_file() else [],
        "harness_log": str(harness_log),
        "api_log": str(api_log),
        "script_api_log": str(script_log) if script_log.is_file() else None,
        "model": spec.model,
        "time_limit_s": spec.time_limit_s,
        "token_budget": spec.token_budget,
        "binary_sha256": binary_hash,
        "task_manifest_sha256": manifest_hash,
        "run_specification_fingerprint": fingerprint,
        "mcp_api_call_count": mcp_calls,
        "mcp_api_error_count": mcp_errors,
        "mcp_transport_error_count": transport_errors,
        "script_api_call_count": script_calls,
        "script_api_error_count": script_errors,
        "api_call_count": total_calls,
        "api_error_count": total_errors,
        "dynamiq_used": dynamiq_used,
        "grade": grade(public_task, answer) if answer.is_file() else None,
    }
    if not answer.is_file():
        record["artifact_status"] = "missing"
    return record

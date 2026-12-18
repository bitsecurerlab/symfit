from __future__ import annotations

from collections import defaultdict
from typing import Any


POLICY = {
    "policy_version": 1,
    "primary": "independent_reachability_success",
    "secondary": "total_wall_time_s",
    "secondary_improvement_fraction": 0.10,
    "maximum_secondary_regression_fraction": 0.10,
    "stable_successes_must_not_regress": True,
    "infrastructure_errors": "defer decision; no selective retries",
}


def decide_candidate(incumbent_batch: dict[str, Any],
                     candidate_batch: dict[str, Any]) -> dict[str, Any]:
    """Apply the preregistered lexicographic pilot rule to paired run batches."""
    incumbent = _group_runs(incumbent_batch)
    candidate = _group_runs(candidate_batch)
    if set(incumbent) != set(candidate):
        raise ValueError("paired batches must contain the same task IDs")
    if not incumbent:
        raise ValueError("paired batches must not be empty")
    _check_settings(incumbent_batch, candidate_batch, incumbent, candidate)
    transitions = {"failure_to_success": [], "success_to_failure": [], "unchanged_success": [],
                   "unchanged_failure": []}
    baseline_successes = candidate_successes = 0
    infra: list[str] = []
    baseline_wall = candidate_wall = 0.0
    baseline_api = candidate_api = 0
    baseline_api_errors = candidate_api_errors = 0
    baseline_tokens = candidate_tokens = 0
    token_observed = True
    api_calls_observed = api_errors_observed = True

    skipped_dynamiq: list[str] = []
    for task_id in sorted(incumbent):
        left_runs = sorted(incumbent[task_id], key=lambda item: item["run_id"])
        right_runs = sorted(candidate[task_id], key=lambda item: item["run_id"])
        if len(left_runs) != len(right_runs):
            raise ValueError(f"attempt count differs for {task_id}")
        for left, right in zip(left_runs, right_runs):
            for arm, run in (("incumbent", left), ("candidate", right)):
                if run.get("status") in {"error", "infrastructure_error", "invalid_workspace_mutation"}:
                    infra.append(f"{arm}:{run.get('run_id')}:{run.get('status')}")
                if isinstance(run.get("grade"), dict) and run["grade"].get("status") == "infrastructure_error":
                    infra.append(f"{arm}:{run.get('run_id')}:grader_infrastructure_error")
                if (run.get("mcp_transport_error_count") or 0) > 0:
                    infra.append(f"{arm}:{run.get('run_id')}:mcp_transport_error")
            if left.get("dynamiq_used") is True and right.get("dynamiq_used") is False:
                skipped_dynamiq.append(task_id)
            left_ok = _success(left)
            right_ok = _success(right)
            baseline_successes += left_ok
            candidate_successes += right_ok
            transition = "unchanged_success" if left_ok and right_ok else (
                "success_to_failure" if left_ok else (
                    "failure_to_success" if right_ok else "unchanged_failure"))
            transitions[transition].append(task_id)
            baseline_wall += float(left.get("wall_time_s") or 0.0)
            candidate_wall += float(right.get("wall_time_s") or 0.0)
            if left.get("api_call_count") is None or right.get("api_call_count") is None:
                api_calls_observed = False
            else:
                baseline_api += int(left["api_call_count"])
                candidate_api += int(right["api_call_count"])
            if left.get("api_error_count") is None or right.get("api_error_count") is None:
                api_errors_observed = False
            else:
                baseline_api_errors += int(left["api_error_count"])
                candidate_api_errors += int(right["api_error_count"])
            if left.get("input_tokens") is None or left.get("output_tokens") is None \
                    or right.get("input_tokens") is None or right.get("output_tokens") is None:
                token_observed = False
            else:
                baseline_tokens += int(left["input_tokens"]) + int(left["output_tokens"])
                candidate_tokens += int(right["input_tokens"]) + int(right["output_tokens"])

    if infra:
        decision, reason = "defer", "one or more attempts had infrastructure errors"
    elif transitions["success_to_failure"]:
        decision, reason = "reject", "candidate regressed an incumbent success"
    elif candidate_successes > baseline_successes:
        decision, reason = "accept", "candidate improved reachability success without regression"
    elif candidate_successes < baseline_successes:
        decision, reason = "reject", "candidate solved fewer paired attempts"
    elif skipped_dynamiq:
        decision, reason = "reject", "candidate skipped Dynamiq on a paired task where incumbent used it"
    elif _reduced(baseline_wall, candidate_wall, 0.10) \
            and (not api_calls_observed or _within_regression(baseline_api, candidate_api, 0.10)) \
            and (not api_errors_observed or _within_regression(baseline_api_errors, candidate_api_errors, 0.10)) \
            and (not token_observed or _within_regression(baseline_tokens, candidate_tokens, 0.10)):
        decision, reason = "accept", "equal success with at least 10% lower total wall time and no guarded regression"
    else:
        decision, reason = "reject", "no predeclared primary or secondary improvement"

    return {
        "schema_version": 1,
        "policy": POLICY,
        "decision": decision,
        "reason": reason,
        "attempts": sum(len(items) for items in incumbent.values()),
        "incumbent_successes": baseline_successes,
        "candidate_successes": candidate_successes,
        "paired_transitions": transitions,
        "resources": {
            "incumbent_total_wall_time_s": round(baseline_wall, 3),
            "candidate_total_wall_time_s": round(candidate_wall, 3),
            "incumbent_api_calls": baseline_api if api_calls_observed else None,
            "candidate_api_calls": candidate_api if api_calls_observed else None,
            "incumbent_api_errors": baseline_api_errors if api_errors_observed else None,
            "candidate_api_errors": candidate_api_errors if api_errors_observed else None,
            "api_calls_observed_for_all": api_calls_observed,
            "api_errors_observed_for_all": api_errors_observed,
            "token_usage_observed_for_all": token_observed,
            "incumbent_tokens": baseline_tokens if token_observed else None,
            "candidate_tokens": candidate_tokens if token_observed else None,
        },
        "infrastructure_errors": infra,
    }


def _group_runs(batch: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    runs = batch.get("runs")
    if not isinstance(runs, list):
        raise ValueError("batch must have a runs list")
    for run in runs:
        if not isinstance(run, dict) or not isinstance(run.get("task_id"), str):
            raise ValueError("every run must include a task_id")
        grouped[run["task_id"]].append(run)
    for task_id, items in grouped.items():
        if len({item.get("run_id") for item in items}) != len(items):
            raise ValueError(f"duplicate run IDs for {task_id}")
    return dict(grouped)


def _check_settings(left_batch: dict[str, Any], right_batch: dict[str, Any],
                    left: dict[str, list[dict[str, Any]]],
                    right: dict[str, list[dict[str, Any]]]) -> None:
    left_runs = [run for values in left.values() for run in values]
    right_runs = [run for values in right.values() for run in values]
    for key in ("model", "time_limit_s", "token_budget"):
        left_values = {run.get(key) for run in left_runs}
        right_values = {run.get(key) for run in right_runs}
        if left_values != right_values:
            raise ValueError(f"paired batches use different {key} settings")
    for task_id in left:
        left_hashes = {run.get("binary_sha256") for run in left[task_id]}
        right_hashes = {run.get("binary_sha256") for run in right[task_id]}
        if left_hashes != right_hashes:
            raise ValueError(f"paired task binary differs for {task_id}")
    left_interfaces = {run.get("interface_hash") for run in left_runs}
    right_interfaces = {run.get("interface_hash") for run in right_runs}
    if len(left_interfaces) != 1 or len(right_interfaces) != 1 or left_interfaces == right_interfaces:
        raise ValueError("each arm must use one distinct fixed interface hash")
    if left_batch.get("max_runs") != right_batch.get("max_runs"):
        raise ValueError("paired batches must declare the same max_runs budget")


def _success(run: dict[str, Any]) -> bool:
    grade = run.get("grade")
    return isinstance(grade, dict) and grade.get("status") == "success" and grade.get("success") is True


def _reduced(baseline: float, candidate: float, fraction: float) -> bool:
    return baseline > 0 and candidate <= baseline * (1.0 - fraction)


def _within_regression(baseline: int, candidate: int, fraction: float) -> bool:
    if baseline == 0:
        return candidate == 0
    return candidate <= baseline * (1.0 + fraction)

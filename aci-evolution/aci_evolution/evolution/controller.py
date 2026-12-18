from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any, Callable

from ..runner.agy import AgyHarness, AgyProposalHarness
from ..runner.batch import run_batch
from ..runner.codex import CodexHarness, CodexProposalHarness
from ..runner.contracts import AgentHarness, RunSpec
from ..runner.interface import interface_hash
from ..runner.sandbox import configured_outer_sandbox
from ..runner.workspace import prepare_public_workspace
from ..optimizer.acceptance import decide_candidate
from ..optimizer.briefing import summarize_trajectories
from ..optimizer.proposal import materialize_runtime_bundle, validate_candidate
from ..optimizer.workspace import prepare_optimizer_workspace
from ..optimizer.runtime_validation import validate_runtime_bundle


SPLITS = ("evolution", "development_validation", "final_holdout")
MAX_GENERATIONS = 3


def load_config(path: Path, *, benchmark_catalog: Path | None = None) -> tuple[dict[str, Any], str]:
    path = path.resolve(strict=True)
    raw = path.read_bytes()
    config = json.loads(raw)
    if not isinstance(config, dict):
        raise ValueError("evolution config must be a JSON object")
    if config.get("schema_version") != 1:
        raise ValueError("unsupported evolution config schema")
    generations = config.get("max_generations")
    if isinstance(generations, bool) or not isinstance(generations, int) or not 1 <= generations <= MAX_GENERATIONS:
        raise ValueError("max_generations must be between 1 and 3")
    if (isinstance(config.get("max_invocations"), bool)
            or not isinstance(config.get("max_invocations"), int)
            or config["max_invocations"] < 1):
        raise ValueError("max_invocations must be a positive integer")
    if not isinstance(config.get("model"), str) or not config["model"]:
        raise ValueError("model must be configured")
    if not isinstance(config.get("splits"), dict):
        raise ValueError("splits must be an object")
    # Validate the configured isolation executable before creating artifacts or
    # reserving any model invocations.
    configured_outer_sandbox(config.get("outer_sandbox"), base_dir=path.parent)
    for key in ("qemu_user_path", "artifacts_dir"):
        if not isinstance(config.get(key), str) or not config[key]:
            raise ValueError(f"{key} must be configured")
    for key in ("time_limit_s", "repeats", "final_repeats", "final_max_invocations", "max_workers"):
        if key in config and (isinstance(config[key], bool) or not isinstance(config[key], int)
                              or config[key] < 1):
            raise ValueError(f"{key} must be a positive integer")
    if config.get("token_budget") is not None and (
            isinstance(config["token_budget"], bool)
            or not isinstance(config["token_budget"], int)
            or config["token_budget"] < 1):
        raise ValueError("token_budget must be a positive integer when provided")
    if config.get("reasoning_effort") is not None and (
            not isinstance(config["reasoning_effort"], str) or not config["reasoning_effort"]):
        raise ValueError("reasoning_effort must be a non-empty string when provided")
    harness_kind = config.get("harness", "codex")
    if harness_kind not in ("codex", "agy"):
        raise ValueError(f"unsupported harness: {harness_kind!r}")
    family_owner: dict[str, str] = {}
    task_owner: dict[str, str] = {}
    for split in SPLITS:
        tasks = config["splits"].get(split)
        if not isinstance(tasks, list) or not tasks:
            raise ValueError(f"split {split} must contain at least one task")
        for task in tasks:
            if not isinstance(task, dict) or not all(isinstance(task.get(key), str) and task[key]
                                                    for key in ("task_id", "family", "public_task")):
                raise ValueError(f"tasks in {split} need task_id, family, and public_task")
            if task["task_id"] in task_owner:
                raise ValueError(f"task {task['task_id']} appears in multiple splits")
            if task["family"] in family_owner and family_owner[task["family"]] != split:
                raise ValueError(f"program family {task['family']} crosses {family_owner[task['family']]} and {split}")
            task_owner[task["task_id"]] = split
            family_owner[task["family"]] = split
    if benchmark_catalog is not None:
        catalog = json.loads(benchmark_catalog.resolve(strict=True).read_text())
        catalog_tasks = {item["task_id"]: item for item in catalog.get("tasks", [])}
        for split in SPLITS:
            for task in config["splits"][split]:
                pinned = catalog_tasks.get(task["task_id"])
                if pinned is None:
                    raise ValueError(f"task {task['task_id']} is absent from the pinned benchmark catalog")
                if task["family"] != pinned["source_family"]:
                    raise ValueError(
                        f"task {task['task_id']} family must match pinned source family "
                        f"{pinned['source_family']}"
                    )
    if int(config.get("repeats", 1)) < 1:
        raise ValueError("repeats must be positive")
    return config, hashlib.sha256(raw).hexdigest()


def _resolve_catalog_path(config_path: Path, repo_root: Path) -> Path:
    raw = json.loads(config_path.resolve(strict=True).read_text())
    override = raw.get("benchmark_catalog") if isinstance(raw, dict) else None
    if isinstance(override, str) and override.strip():
        return _resolve(config_path.resolve().parent, override)
    return repo_root / "aci-evolution" / "benchmark" / "catalog.json"


def run_evolution(config_path: Path, *, repo_root: Path,
                  solver_harness: AgentHarness | None = None,
                  proposal_harness: Any | None = None,
                  runtime_validate: Callable[..., dict[str, Any]] | None = None,
                  grade: Callable[[Path, Path], dict[str, Any]],
                  resume: bool = False) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    catalog_path = _resolve_catalog_path(config_path, repo_root)
    config, config_hash = load_config(config_path, benchmark_catalog=catalog_path)
    base = config_path.resolve().parent
    resolve = lambda value: _resolve(base, value)
    artifacts = resolve(config["artifacts_dir"])
    artifacts.mkdir(parents=True, exist_ok=True)
    state_path = artifacts / "evolution-state.json"
    if state_path.exists():
        if not resume:
            raise FileExistsError(f"checkpoint already exists: {state_path}; pass resume")
        state = json.loads(state_path.read_text())
        if state.get("config_hash") != config_hash:
            raise ValueError("resume config hash differs from the checkpoint")
    else:
        if resume:
            raise FileNotFoundError("cannot resume without evolution-state.json")
        baseline_dir = resolve(config["baseline_interface"]) if config.get("baseline_interface") else (
            repo_root / "aci-evolution" / "interface" / "baseline")
        baseline_hash = interface_hash(repo_root, baseline_dir)
        state = {
            "schema_version": 1,
            "config_hash": config_hash,
            "status": "running",
            "generation": 1,
            "invocations_reserved": 0,
            "reservations": [],
            "incumbent_interface": str(baseline_dir),
            "incumbent_interface_hash": baseline_hash,
            "history": [],
            "final_evaluation": None,
        }
        _save_state(state_path, state)

    if state.get("status") == "evolution_complete":
        return state
    state["status"] = "running"
    _save_state(state_path, state)
    harness_kind = str(config.get("harness", "codex"))
    outer_sandbox = configured_outer_sandbox(config.get("outer_sandbox"), base_dir=base)
    if solver_harness is None:
        solver_harness = (
            AgyHarness(repo_root=repo_root, agy_executable=str(config.get("agy", "agy")),
                       outer_sandbox=outer_sandbox)
            if harness_kind == "agy" else
            CodexHarness(repo_root=repo_root, codex_executable=str(config.get("codex", "codex")),
                         outer_sandbox=outer_sandbox)
        )
    if proposal_harness is None:
        proposal_harness = (
            AgyProposalHarness(agy_executable=str(config.get("agy", "agy")),
                               outer_sandbox=outer_sandbox)
            if harness_kind == "agy" else
            CodexProposalHarness(codex_executable=str(config.get("codex", "codex")),
                                 outer_sandbox=outer_sandbox)
        )
    runtime_validate = runtime_validate or validate_runtime_bundle
    qemu = resolve(config["qemu_user_path"])
    repeats = int(config.get("repeats", 1))
    limit = int(config.get("time_limit_s", 900))
    token_budget = config.get("token_budget")
    reasoning_effort = config.get("reasoning_effort")
    max_workers = int(config.get("max_workers", 1))

    while state["generation"] <= config["max_generations"]:
        generation = state["generation"]
        gen_root = artifacts / f"generation-{generation:03d}"
        incumbent = Path(state["incumbent_interface"])
        incumbent_hash = interface_hash(repo_root, incumbent)
        if incumbent_hash != state["incumbent_interface_hash"]:
            raise ValueError("incumbent interface changed since checkpoint")

        evolution_specs, evolution_public = _prepare_specs(
            config["splits"]["evolution"], split="evolution", generation=generation,
            interface_dir=incumbent, interface_digest=incumbent_hash, repeats=repeats,
            gen_root=gen_root, artifacts=artifacts, repo_root=repo_root, base=base,
            qemu=qemu, model=config["model"], time_limit_s=limit, token_budget=token_budget,
            reasoning_effort=reasoning_effort)
        if not _reserve(state, state_path, f"g{generation}:evolution", len(evolution_specs),
                        int(config["max_invocations"])):
            state["status"] = "budget_exhausted"
            _save_state(state_path, state)
            return state
        evo_batch_path = gen_root / "evolution-batch.json"
        evo_batch = run_batch(evolution_specs, harness=solver_harness,
                              public_tasks=evolution_public, grade=grade,
                              max_runs=len(evolution_specs), batch_path=evo_batch_path,
                              resume=resume, max_workers=max_workers)
        state["phase"] = f"g{generation}:evolution-complete"
        _save_state(state_path, state)

        briefing_path = gen_root / "development-briefing.json"
        summarize_trajectories([spec.artifacts_dir / spec.run_id for spec in evolution_specs],
                               briefing_path)
        opt_workspace = gen_root / "optimizer-workspace"
        if not opt_workspace.exists():
            prepare_optimizer_workspace(incumbent, briefing_path, opt_workspace,
                                       optimizer_prompt=repo_root / "aci-evolution" / "aci_evolution" / "optimizer" / "prompt.md")
        proposal_run_id = f"g{generation:03d}-proposal"
        proposal_run_dir = artifacts / "proposal-runs" / proposal_run_id
        proposal_record_path = proposal_run_dir / "proposal-run.json"
        if proposal_record_path.is_file():
            proposal_record = json.loads(proposal_record_path.read_text())
        elif proposal_run_dir.exists():
            proposal_record = {"run_id": proposal_run_id, "status": "interrupted",
                               "error": "proposal run started but has no completion record"}
            proposal_record_path.write_text(json.dumps(proposal_record, indent=2) + "\n")
        else:
            if not _reserve(state, state_path, f"g{generation}:proposal", 1,
                            int(config["max_invocations"])):
                state["status"] = "budget_exhausted"
                _save_state(state_path, state)
                return state
            proposal_record = proposal_harness.run(
                workspace=opt_workspace,
                artifacts_dir=artifacts / "proposal-runs",
                model=config["model"], run_id=proposal_run_id,
                parent_interface_hash=incumbent_hash, time_limit_s=max(limit, 600))
        if proposal_record.get("status") != "completed":
            decision = {"decision": "reject", "reason": "candidate proposal did not complete"}
            _record_generation(state, state_path, generation, incumbent, incumbent_hash,
                               decision, evo_batch_path, proposal_record_path, None)
            continue

        candidate_dir = opt_workspace / "candidate"
        candidate_runtime = gen_root / "candidate-runtime"
        try:
            validation = validate_candidate(incumbent, candidate_dir,
                                           expected_parent_hash=incumbent_hash,
                                           actual_parent_hash=incumbent_hash)
            validation["runtime"] = runtime_validate(candidate_dir, repo_root=repo_root)
            if not candidate_runtime.exists():
                materialize_runtime_bundle(candidate_dir, candidate_runtime)
            candidate_hash = interface_hash(repo_root, candidate_runtime)
        except (OSError, ValueError, RuntimeError, TimeoutError, json.JSONDecodeError) as exc:
            decision = {"decision": "defer", "reason": f"candidate validation did not complete: {exc}"}
            _record_generation(state, state_path, generation, incumbent, incumbent_hash,
                               decision, evo_batch_path, proposal_record_path, None)
            continue

        validation_split = config["splits"]["development_validation"]
        incumbent_specs, incumbent_public = _prepare_specs(
            validation_split, split="validation-incumbent", generation=generation,
            interface_dir=incumbent, interface_digest=incumbent_hash, repeats=repeats,
            gen_root=gen_root, artifacts=artifacts, repo_root=repo_root, base=base,
            qemu=qemu, model=config["model"], time_limit_s=limit, token_budget=token_budget,
            reasoning_effort=reasoning_effort)
        candidate_specs, candidate_public = _prepare_specs(
            validation_split, split="validation-candidate", generation=generation,
            interface_dir=candidate_runtime, interface_digest=candidate_hash, repeats=repeats,
            gen_root=gen_root, artifacts=artifacts, repo_root=repo_root, base=base,
            qemu=qemu, model=config["model"], time_limit_s=limit, token_budget=token_budget,
            reasoning_effort=reasoning_effort)
        if not _reserve(state, state_path, f"g{generation}:validation", len(incumbent_specs) + len(candidate_specs),
                        int(config["max_invocations"])):
            state["status"] = "budget_exhausted"
            _save_state(state_path, state)
            return state
        incumbent_batch_path = gen_root / "validation-incumbent-batch.json"
        candidate_batch_path = gen_root / "validation-candidate-batch.json"
        incumbent_batch = run_batch(incumbent_specs, harness=solver_harness,
                                    public_tasks=incumbent_public, grade=grade,
                                    max_runs=len(incumbent_specs), batch_path=incumbent_batch_path,
                                    resume=resume, max_workers=max_workers)
        candidate_batch = run_batch(candidate_specs, harness=solver_harness,
                                    public_tasks=candidate_public, grade=grade,
                                    max_runs=len(candidate_specs), batch_path=candidate_batch_path,
                                    resume=resume, max_workers=max_workers)
        decision = decide_candidate(incumbent_batch, candidate_batch)
        decision_path = gen_root / "decision.json"
        decision_path.write_text(json.dumps(decision, indent=2) + "\n")
        accepted = decision["decision"] == "accept"
        selected = candidate_runtime if accepted else incumbent
        selected_hash = candidate_hash if accepted else incumbent_hash
        _record_generation(state, state_path, generation, selected, selected_hash,
                           decision, evo_batch_path, proposal_record_path, candidate_runtime,
                           validation={"incumbent": str(incumbent_batch_path),
                                      "candidate": str(candidate_batch_path),
                                      "candidate_validation": validation})

    state["status"] = "evolution_complete"
    state.pop("phase", None)
    _save_state(state_path, state)
    return state


def _prepare_specs(tasks: list[dict[str, Any]], *, split: str, generation: int,
                   interface_dir: Path, interface_digest: str, repeats: int,
                   gen_root: Path, artifacts: Path, repo_root: Path, base: Path,
                   qemu: Path, model: str, time_limit_s: int,
                   token_budget: int | None,
                   reasoning_effort: str | None = None) -> tuple[list[RunSpec], dict[str, Path]]:
    specs: list[RunSpec] = []
    public_tasks: dict[str, Path] = {}
    for task in tasks:
        task_id = task["task_id"]
        public_task = _resolve(base, task["public_task"])
        public_tasks[task_id] = public_task
        for attempt in range(1, repeats + 1):
            run_id = f"g{generation:03d}-{split}-{task_id}-r{attempt:02d}"
            workspace = gen_root / "workspaces" / split / run_id
            if not workspace.exists():
                prepare_public_workspace(public_task, workspace, repo_root=repo_root,
                                         interface_dir=interface_dir)
            specs.append(RunSpec(
                task_id=task_id,
                interface_hash=interface_digest,
                public_workspace=workspace,
                artifacts_dir=artifacts / "runs" / split,
                model=model,
                run_id=run_id,
                time_limit_s=time_limit_s,
                token_budget=token_budget,
                qemu_user_path=qemu,
                interface_dir=interface_dir,
                reasoning_effort=reasoning_effort,
            ))
    return specs, public_tasks


def _reserve(state: dict[str, Any], state_path: Path, reservation: str,
             count: int, limit: int) -> bool:
    if reservation in state["reservations"]:
        return True
    if state["invocations_reserved"] + count > limit:
        return False
    state["invocations_reserved"] += count
    state["reservations"].append(reservation)
    state["phase"] = reservation
    _save_state(state_path, state)
    return True


def _record_generation(state: dict[str, Any], state_path: Path, generation: int,
                       selected: Path, selected_hash: str, decision: dict[str, Any],
                       evolution_batch: Path, proposal_run: Path,
                       candidate: Path | None,
                       validation: dict[str, Any] | None = None) -> None:
    state["history"].append({
        "generation": generation,
        "incumbent_interface": str(state["incumbent_interface"]),
        "incumbent_interface_hash": state["incumbent_interface_hash"],
        "selected_interface": str(selected),
        "selected_interface_hash": selected_hash,
        "decision": decision,
        "evolution_batch": str(evolution_batch),
        "proposal_run": str(proposal_run),
        "candidate_interface": str(candidate) if candidate else None,
        "validation": validation,
    })
    state["incumbent_interface"] = str(selected)
    state["incumbent_interface_hash"] = selected_hash
    state["generation"] = generation + 1
    state.pop("phase", None)
    _save_state(state_path, state)


def _resolve(base: Path, value: str) -> Path:
    path = Path(value)
    return path.resolve() if path.is_absolute() else (base / path).resolve()


def _save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2) + "\n")
    temporary.replace(path)


def freeze_interface(state_path: Path, destination: Path, *, repo_root: Path) -> dict[str, Any]:
    state_path = state_path.resolve(strict=True)
    state = json.loads(state_path.read_text())
    if state.get("status") != "evolution_complete":
        raise ValueError("freeze is allowed only after evolution completes")
    if state.get("frozen_interface"):
        raise FileExistsError("this evolution state is already frozen")
    source = Path(state["incumbent_interface"]).resolve(strict=True)
    actual_hash = interface_hash(repo_root, source)
    if actual_hash != state["incumbent_interface_hash"]:
        raise ValueError("incumbent interface hash changed before freeze")
    destination = destination.resolve()
    if destination.exists():
        raise FileExistsError(destination)
    if source in destination.parents or destination in source.parents:
        raise ValueError("frozen interface must be separate from the incumbent tree")
    shutil.copytree(source, destination)
    freeze = {
        "schema_version": 1,
        "config_hash": state["config_hash"],
        "parent_interface_hash": actual_hash,
        "frozen_interface_hash": interface_hash(repo_root, destination),
        "interface_path": str(destination),
        "evolution_state": str(state_path),
    }
    sidecar = destination.with_name(destination.name + ".freeze.json")
    sidecar.write_text(json.dumps(freeze, indent=2) + "\n")
    state["frozen_interface"] = str(destination)
    state["frozen_interface_hash"] = freeze["frozen_interface_hash"]
    state["freeze_record"] = str(sidecar)
    _save_state(state_path, state)
    return freeze


def run_final_evaluation(config_path: Path, state_path: Path, *, repo_root: Path,
                         solver_harness: AgentHarness | None = None,
                         grade: Callable[[Path, Path], dict[str, Any]]) -> dict[str, Any]:
    """Run the separately gated held-out comparison once; it never selects an interface."""
    repo_root = repo_root.resolve()
    catalog_path = _resolve_catalog_path(config_path, repo_root)
    config, config_hash = load_config(config_path, benchmark_catalog=catalog_path)
    state_path = state_path.resolve(strict=True)
    state = json.loads(state_path.read_text())
    if state.get("config_hash") != config_hash:
        raise ValueError("final-evaluation config differs from evolution config")
    frozen = state.get("frozen_interface")
    if state.get("status") != "evolution_complete" or not frozen:
        raise ValueError("final evaluation requires an explicitly frozen completed evolution")
    final_state = state.get("final_evaluation") or {}
    if final_state.get("status") == "completed":
        return final_state
    frozen_dir = Path(frozen).resolve(strict=True)
    frozen_hash = interface_hash(repo_root, frozen_dir)
    if frozen_hash != state.get("frozen_interface_hash"):
        raise ValueError("frozen interface hash changed")
    artifacts = _resolve(config_path.resolve().parent, config["artifacts_dir"])
    baseline_dir = (_resolve(config_path.resolve().parent, config["baseline_interface"])
                    if config.get("baseline_interface") else repo_root / "aci-evolution" / "interface" / "baseline")
    repeats = int(config.get("final_repeats", config.get("repeats", 1)))
    tasks = config["splits"]["final_holdout"]
    required_invocations = len(tasks) * repeats * 2
    final_budget = int(config.get("final_max_invocations", required_invocations))
    if required_invocations > final_budget:
        raise ValueError("final evaluation exceeds its separately configured invocation budget")
    state["final_evaluation"] = {"status": "running", "reserved_invocations": required_invocations}
    _save_state(state_path, state)

    qemu = _resolve(config_path.resolve().parent, config["qemu_user_path"])
    common = {
        "repeats": repeats,
        "gen_root": artifacts / "final-evaluation",
        "artifacts": artifacts,
        "repo_root": repo_root,
        "base": config_path.resolve().parent,
        "qemu": qemu,
        "model": config["model"],
        "time_limit_s": int(config.get("time_limit_s", 900)),
        "token_budget": config.get("token_budget"),
        "reasoning_effort": config.get("reasoning_effort"),
    }
    baseline_hash = interface_hash(repo_root, baseline_dir)
    baseline_specs, baseline_public = _prepare_specs(
        tasks, split="final-baseline", interface_dir=baseline_dir,
        interface_digest=baseline_hash, generation=0, **common)
    evolved_specs, evolved_public = _prepare_specs(
        tasks, split="final-evolved", interface_dir=frozen_dir,
        interface_digest=frozen_hash, generation=0, **common)
    harness_kind = str(config.get("harness", "codex"))
    outer_sandbox = configured_outer_sandbox(
        config.get("outer_sandbox"), base_dir=config_path.resolve().parent)
    if solver_harness is None:
        solver_harness = (
            AgyHarness(repo_root=repo_root, agy_executable=str(config.get("agy", "agy")),
                       outer_sandbox=outer_sandbox)
            if harness_kind == "agy" else
            CodexHarness(repo_root=repo_root, codex_executable=str(config.get("codex", "codex")),
                         outer_sandbox=outer_sandbox)
        )
    baseline_path = artifacts / "final-evaluation" / "baseline-batch.json"
    evolved_path = artifacts / "final-evaluation" / "evolved-batch.json"
    max_workers = int(config.get("max_workers", 1))
    baseline_batch = run_batch(baseline_specs, harness=solver_harness,
                               public_tasks=baseline_public, grade=grade,
                               max_runs=len(baseline_specs), batch_path=baseline_path,
                               resume=True, max_workers=max_workers)
    evolved_batch = run_batch(evolved_specs, harness=solver_harness,
                              public_tasks=evolved_public, grade=grade,
                              max_runs=len(evolved_specs), batch_path=evolved_path,
                              resume=True, max_workers=max_workers)
    rows = _final_rows(baseline_batch, evolved_batch)
    report = {
        "schema_version": 1,
        "config_hash": config_hash,
        "baseline_interface_hash": baseline_hash,
        "frozen_interface_hash": frozen_hash,
        "attempts_per_arm": required_invocations // 2,
        "baseline_successes": sum(row["baseline_success"] for row in rows),
        "evolved_successes": sum(row["evolved_success"] for row in rows),
        "paired_transitions": {
            "failure_to_success": [row["task_id"] for row in rows
                                   if not row["baseline_success"] and row["evolved_success"]],
            "success_to_failure": [row["task_id"] for row in rows
                                   if row["baseline_success"] and not row["evolved_success"]],
        },
        "rows": rows,
        "baseline_batch": str(baseline_path),
        "evolved_batch": str(evolved_path),
        "selection_performed": False,
    }
    report_path = artifacts / "final-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    state["final_evaluation"] = {"status": "completed", "report": str(report_path),
                                 "reserved_invocations": required_invocations}
    _save_state(state_path, state)
    return report


def _final_rows(baseline: dict[str, Any], evolved: dict[str, Any]) -> list[dict[str, Any]]:
    left: dict[str, list[dict[str, Any]]] = {}
    right: dict[str, list[dict[str, Any]]] = {}
    for run in baseline["runs"]:
        left.setdefault(run["task_id"], []).append(run)
    for run in evolved["runs"]:
        right.setdefault(run["task_id"], []).append(run)
    if left.keys() != right.keys():
        raise ValueError("final batches do not contain the same held-out tasks")
    rows = []
    for task_id in sorted(left):
        a_runs = sorted(left[task_id], key=lambda item: item["run_id"])
        b_runs = sorted(right[task_id], key=lambda item: item["run_id"])
        if len(a_runs) != len(b_runs):
            raise ValueError(f"final repeat count differs for {task_id}")
        for attempt, (a, b) in enumerate(zip(a_runs, b_runs), start=1):
            rows.append({
                "task_id": task_id,
                "attempt": attempt,
                "binary_sha256": a.get("binary_sha256"),
                "baseline_success": _graded_success(a),
                "evolved_success": _graded_success(b),
                "baseline_status": a.get("grade", {}).get("status") if a.get("grade") else a.get("status"),
                "evolved_status": b.get("grade", {}).get("status") if b.get("grade") else b.get("status"),
                "baseline_wall_time_s": a.get("wall_time_s"),
                "evolved_wall_time_s": b.get("wall_time_s"),
                "baseline_tokens": _sum_tokens(a),
                "evolved_tokens": _sum_tokens(b),
            })
    return rows


def _graded_success(run: dict[str, Any]) -> bool:
    grade = run.get("grade")
    return bool(isinstance(grade, dict) and grade.get("status") == "success"
                and grade.get("success") is True)


def _sum_tokens(run: dict[str, Any]) -> int | None:
    if run.get("input_tokens") is None or run.get("output_tokens") is None:
        return None
    return int(run["input_tokens"]) + int(run["output_tokens"])

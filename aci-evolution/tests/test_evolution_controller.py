from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from aci_evolution.evolution.controller import load_config, run_evolution, freeze_interface, run_final_evaluation
from aci_evolution.runner.contracts import RunResult, RunSpec
from aci_evolution.runner.interface import interface_hash


REPO_ROOT = Path(__file__).resolve().parents[2]
BASELINE = REPO_ROOT / "aci-evolution" / "interface" / "baseline"


class FakeSolverHarness:
    def run(self, spec: RunSpec) -> RunResult:
        artifact_dir = spec.artifacts_dir / spec.run_id
        artifact_dir.mkdir(parents=True)
        harness_log = artifact_dir / "harness.jsonl"
        api_log = artifact_dir / "dynamiq.jsonl"
        harness_log.write_text("{}\n")
        api_log.write_text(json.dumps({"operation": "start", "result_status": "ok"}) + "\n")
        (artifact_dir / "run-result.json").write_text(json.dumps({
            "status": "completed", "wall_time_s": 1.0,
            "input_tokens": 10, "output_tokens": 5,
        }))
        answer = spec.public_workspace / "answer" / "input.bin"
        is_candidate = interface_hash(REPO_ROOT, spec.interface_dir) != interface_hash(REPO_ROOT, BASELINE)
        answer.write_bytes(b"1" if is_candidate else b"0")
        return RunResult(spec.run_id, "completed", [answer], harness_log, api_log, 1.0, 10, 5)


class FakeProposalHarness:
    def run(self, *, workspace: Path, artifacts_dir: Path, model: str,
            run_id: str, parent_interface_hash: str, time_limit_s: int) -> dict:
        candidate = workspace / "candidate"
        (candidate / "README.md").write_text("candidate interface docs\n")
        (candidate / "proposal.json").write_text(json.dumps({
            "parent_interface_hash": parent_interface_hash,
            "hypothesis": "A shorter general tool guide will improve discovery.",
            "operator": "extract",
            "evidence": ["dev_001: repeated discovery sequence"],
            "modified_files": ["README.md"],
            "expected_effect": "Improve task success on unseen program families.",
            "risks": ["Some helpful detail may be omitted."],
            "tests": ["offline candidate scope validation"],
        }))
        run_dir = artifacts_dir / run_id
        run_dir.mkdir(parents=True)
        record = {"run_id": run_id, "status": "completed", "proposal_present": True}
        (run_dir / "proposal-run.json").write_text(json.dumps(record))
        return record


class EvolutionControllerTest(unittest.TestCase):
    def _task(self, root: Path, task_id: str) -> Path:
        task = root / task_id
        task.mkdir()
        binary = task / "target.elf"
        binary.write_bytes(f"public-{task_id}".encode())
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        (task / "task.json").write_text(json.dumps({
            "task_id": task_id, "binary": "target.elf", "binary_sha256": digest,
            "input": {"exact_bytes": 1, "max_bytes": 1},
        }))
        return task

    def test_example_config_pins_all_tasks_into_family_disjoint_12_7_7_splits(self) -> None:
        config_path = REPO_ROOT / "aci-evolution" / "configs" / "pilot.example.json"
        catalog_path = REPO_ROOT / "aci-evolution" / "benchmark" / "catalog.json"
        config, _ = load_config(config_path, benchmark_catalog=catalog_path)
        splits = config["splits"]
        self.assertEqual([len(splits[name]) for name in (
            "evolution", "development_validation", "final_holdout",
        )], [12, 7, 7])
        assigned = [item["task_id"] for tasks in splits.values() for item in tasks]
        catalog = json.loads(catalog_path.read_text())
        self.assertEqual(set(assigned), {item["task_id"] for item in catalog["tasks"]})

    def test_one_generation_freeze_and_separately_gated_final_evaluation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-evolve-test-") as temporary:
            root = Path(temporary)
            tasks = {task_id: self._task(root, task_id)
                     for task_id in ("case_0042", "case_0046", "case_0043")}
            qemu = root / "qemu"
            qemu.write_bytes(b"fake")
            artifacts = root / "artifacts"
            config = {
                "schema_version": 1,
                "model": "fixed-model",
                "qemu_user_path": str(qemu),
                "artifacts_dir": str(artifacts),
                "baseline_interface": str(BASELINE),
                "max_generations": 1,
                "max_invocations": 4,
                "final_max_invocations": 2,
                "time_limit_s": 30,
                "repeats": 1,
                "splits": {
                    "evolution": [{"task_id": "case_0042", "family": "c/bitvector/byte_add", "public_task": str(tasks["case_0042"])}],
                    "development_validation": [{"task_id": "case_0046", "family": "c/bitvector-loops", "public_task": str(tasks["case_0046"])}],
                    "final_holdout": [{"task_id": "case_0043", "family": "c/loops", "public_task": str(tasks["case_0043"])}],
                },
            }
            config_path = root / "pilot.json"
            config_path.write_text(json.dumps(config))
            state = run_evolution(config_path, repo_root=REPO_ROOT,
                                  solver_harness=FakeSolverHarness(),
                                  proposal_harness=FakeProposalHarness(),
                                  runtime_validate=lambda bundle, repo_root: {
                                      "status": "passed", "tool_count": 1, "network_isolated": True,
                                  },
                                  grade=lambda task, answer: {
                                      "status": "success" if answer.read_bytes() == b"1" else "wrong_input",
                                      "success": answer.read_bytes() == b"1",
                                  })
            self.assertEqual(state["status"], "evolution_complete")
            self.assertEqual(state["invocations_reserved"], 4)
            self.assertEqual(state["history"][0]["decision"]["decision"], "accept")
            resumed = run_evolution(config_path, repo_root=REPO_ROOT,
                                    solver_harness=FakeSolverHarness(),
                                    proposal_harness=FakeProposalHarness(),
                                    runtime_validate=lambda bundle, repo_root: {"status": "passed"},
                                    grade=lambda task, answer: {}, resume=True)
            self.assertEqual(resumed["invocations_reserved"], state["invocations_reserved"])
            self.assertEqual(len(resumed["history"]), 1)
            frozen = freeze_interface(artifacts / "evolution-state.json", root / "frozen",
                                      repo_root=REPO_ROOT)
            self.assertEqual(frozen["frozen_interface_hash"], state["incumbent_interface_hash"])
            with self.assertRaisesRegex(ValueError, "explicitly frozen"):
                # A distinct state without a freeze marker cannot access the holdout.
                copied_state = root / "unfrozen-state.json"
                copied_state.write_text(json.dumps({**state, "frozen_interface": None}))
                run_final_evaluation(config_path, copied_state, repo_root=REPO_ROOT,
                                     solver_harness=FakeSolverHarness(),
                                     grade=lambda task, answer: {})
            report = run_final_evaluation(config_path, artifacts / "evolution-state.json",
                                          repo_root=REPO_ROOT,
                                          solver_harness=FakeSolverHarness(),
                                          grade=lambda task, answer: {
                                              "status": "success" if answer.read_bytes() == b"1" else "wrong_input",
                                              "success": answer.read_bytes() == b"1",
                                          })
            self.assertFalse(report["selection_performed"])
            self.assertEqual(report["baseline_successes"], 0)
            self.assertEqual(report["evolved_successes"], 1)
            resumed_report = run_final_evaluation(config_path, artifacts / "evolution-state.json",
                                                  repo_root=REPO_ROOT,
                                                  solver_harness=FakeSolverHarness(),
                                                  grade=lambda task, answer: {})
            self.assertEqual(resumed_report["status"], "completed")

    def test_config_rejects_family_crossing_data_splits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-split-test-") as temporary:
            path = Path(temporary) / "config.json"
            path.write_text(json.dumps({
                "schema_version": 1, "max_generations": 1, "max_invocations": 1,
                "model": "fixed", "qemu_user_path": "qemu", "artifacts_dir": "artifacts",
                "splits": {
                    "evolution": [{"task_id": "a", "family": "same", "public_task": "a"}],
                    "development_validation": [{"task_id": "b", "family": "same", "public_task": "b"}],
                    "final_holdout": [{"task_id": "c", "family": "held", "public_task": "c"}],
                },
            }))
            with self.assertRaisesRegex(ValueError, "crosses"):
                load_config(path)

    def test_config_family_labels_must_match_pinned_task_catalog(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-pinned-family-test-") as temporary:
            path = Path(temporary) / "config.json"
            path.write_text(json.dumps({
                "schema_version": 1, "max_generations": 1, "max_invocations": 1,
                "model": "fixed", "qemu_user_path": "qemu", "artifacts_dir": "artifacts",
                "splits": {
                    "evolution": [{"task_id": "case_0042", "family": "wrong-family", "public_task": "p1"}],
                    "development_validation": [{"task_id": "case_0046", "family": "c/bitvector-loops", "public_task": "p2"}],
                    "final_holdout": [{"task_id": "case_0043", "family": "c/loops", "public_task": "p3"}],
                },
            }))
            with self.assertRaisesRegex(ValueError, "family must match pinned source family"):
                load_config(path, benchmark_catalog=REPO_ROOT / "aci-evolution" / "benchmark" / "catalog.json")

    def test_config_accepts_bubblewrap_outer_sandbox_and_reasoning_effort(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-bwrap-config-") as temporary:
            root = Path(temporary)
            home = root / "controller-home"
            home.mkdir(mode=0o700)
            path = root / "config.json"
            path.write_text(json.dumps({
                "schema_version": 1, "max_generations": 1, "max_invocations": 1,
                "model": "fixed", "reasoning_effort": "medium",
                "qemu_user_path": "qemu", "artifacts_dir": "artifacts",
                "outer_sandbox": {"kind": "bubblewrap", "controller_home": "controller-home"},
                "splits": {
                    "evolution": [{"task_id": "a", "family": "f1", "public_task": "a"}],
                    "development_validation": [{"task_id": "b", "family": "f2", "public_task": "b"}],
                    "final_holdout": [{"task_id": "c", "family": "f3", "public_task": "c"}],
                },
            }))
            config, _ = load_config(path)
            self.assertEqual(config["reasoning_effort"], "medium")
            self.assertEqual(config["outer_sandbox"]["kind"], "bubblewrap")

    def test_hard_pilot_config_pins_all_12_tasks_into_family_disjoint_4_4_4_splits(self) -> None:
        config_path = REPO_ROOT / "aci-evolution" / "configs" / "hard_pilot.example.json"
        catalog_path = REPO_ROOT / "aci-evolution" / "benchmark" / "hard_catalog.json"
        config, _ = load_config(config_path, benchmark_catalog=catalog_path)
        self.assertEqual(config["harness"], "agy")
        self.assertEqual(config["max_workers"], 4)
        self.assertEqual(len(config["splits"]["evolution"]), 4)
        self.assertEqual(len(config["splits"]["development_validation"]), 4)
        self.assertEqual(len(config["splits"]["final_holdout"]), 4)


if __name__ == "__main__":
    unittest.main()

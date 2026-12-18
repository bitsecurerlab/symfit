from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from aci_evolution.optimizer.briefing import summarize_trajectories
from aci_evolution.optimizer.proposal import materialize_runtime_bundle, validate_candidate
from aci_evolution.optimizer.workspace import prepare_optimizer_workspace
from aci_evolution.runner.interface import interface_hash


REPO_ROOT = Path(__file__).resolve().parents[2]
BASELINE = REPO_ROOT / "aci-evolution" / "interface" / "baseline"


class OptimizerPreparationTest(unittest.TestCase):
    def test_briefing_counts_primitive_calls_without_raw_arguments(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-briefing-test-") as temporary:
            root = Path(temporary)
            run_dir = root / "run-1"
            run_dir.mkdir()
            (run_dir / "run-result.json").write_text(json.dumps({
                "status": "completed", "wall_time_s": 12.5,
                "input_tokens": 100, "output_tokens": 20,
            }))
            (run_dir / "evaluation.json").write_text(json.dumps({
                "grade": {"status": "wrong_input", "success": False},
                "script_api_log": str(run_dir / "dynamiq-script.jsonl"),
            }))
            (run_dir / "dynamiq.jsonl").write_text("\n".join([
                json.dumps({"operation": "start", "result_status": "ok", "args": {"target": "/private/path"}}),
                json.dumps({"operation": "advance", "result_status": "error", "error_type": "TimeoutError",
                            "state_before": "running", "state_after": "running", "args": {"raw": "SECRET_INPUT"}}),
                json.dumps({"operation": "get_state", "result_status": "ok"}),
            ]) + "\n")
            (run_dir / "dynamiq-script.jsonl").write_text(json.dumps({
                "operation": "solve_for", "result_status": "ok",
                "args": {"condition": "PRIVATE_CONDITION"},
            }) + "\n")
            output = root / "briefing.json"
            result = summarize_trajectories([run_dir], output)
            self.assertEqual(result["operation_counts"], {
                "advance": 1, "get_state": 1, "solve_for": 1, "start": 1,
            })
            self.assertTrue(result["cases"][0]["dynamiq_used"])
            self.assertEqual(result["cases"][0]["mcp_primitive_calls"], 3)
            self.assertEqual(result["cases"][0]["script_primitive_calls"], 1)
            self.assertEqual(result["error_counts"], {"TimeoutError": 1})
            rendered = output.read_text()
            self.assertNotIn("SECRET_INPUT", rendered)
            self.assertNotIn("/private/path", rendered)
            self.assertNotIn("PRIVATE_CONDITION", rendered)

    def test_briefing_summarizes_extension_outcomes_without_leaking_values(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-briefing-ext-test-") as temporary:
            root = Path(temporary)
            run_dir = root / "run-1"
            run_dir.mkdir()
            (run_dir / "run-result.json").write_text(json.dumps({
                "status": "completed", "wall_time_s": 8.0,
                "input_tokens": 200, "output_tokens": 50,
            }))
            (run_dir / "evaluation.json").write_text(json.dumps({
                "grade": {"status": "wrong_input", "success": False},
            }))
            (run_dir / "dynamiq.jsonl").write_text("\n".join([
                json.dumps({
                    "layer": "dynamiq",
                    "operation": "recent_path_constraints",
                    "result_status": "ok",
                    "result_summary": {
                        "result": {
                            "constraints": [
                                {"label": "0x10", "pc": "0x4000901234", "expression": "true"},
                                {"label": "0x20", "pc": "0x401200", "expression": "input(0) == 1"},
                                {"label": "0x20", "pc": "0x401240", "expression": "input(0) == 1"},
                            ]
                        }
                    },
                }),
                json.dumps({
                    "layer": "aci_extension",
                    "operation": "aci_concolic_search",
                    "result_status": "ok",
                    "args": {"args": [], "seed_hex": "ab" * 100, "target": "./target.elf", "constraint_limit": 64},
                    "result_summary": {
                        "reached": False,
                        "stop_reason": "max_iterations",
                        "best_input_hex": "deadbeef",
                        "stats": {"iterations": 40, "solves": 80, "unsat_solves": 60, "unique_edges": 15, "max_constraint_depth": 64},
                    },
                }),
                json.dumps({
                    "layer": "aci_extension",
                    "operation": "aci_concolic_search",
                    "result_status": "ok",
                    "args": {"args": [], "seed_hex": "cd" * 40, "unsafe param": "z" * 200},
                    "result_summary": {
                        "reached": True,
                        "stop_reason": "unsafe secret value with spaces",
                    },
                }),
            ]) + "\n")
            (run_dir / "harness.jsonl").write_text("\n".join([
                json.dumps({"event": "step_update", "step_update": {"state": "ERROR", "step_type": "agent_response"}}),
                json.dumps({"event": "step_update", "step_update": {"state": "ERROR", "step_type": "agent_response"}}),
            ]) + "\n")
            output = root / "briefing.json"
            result = summarize_trajectories([run_dir], output)
            self.assertEqual(result["extension_outcomes"], [
                {"operation": "aci_concolic_search", "reached": "false", "stop_reason": "max_iterations", "count": 1},
                {"operation": "aci_concolic_search", "reached": "true", "stop_reason": "none", "count": 1},
            ])
            self.assertEqual(result["large_arg_parameters"], [
                {"operation": "aci_concolic_search", "parameter": "seed_hex", "count": 2, "max_chars": 200},
            ])
            self.assertEqual(result["extension_stats"], {
                "aci_concolic_search": {
                    "calls": 2,
                    "reached_count": 1,
                    "total_iterations": 40,
                    "total_solves": 80,
                    "total_unsat_solves": 60,
                    "max_constraint_depth_observed": 64,
                    "saturated_depth_calls": 1,
                },
            })
            self.assertEqual(result["constraint_diagnostics"], {
                "duplicate_label_in_trace_constraints": 1,
                "high_unsat_extension_calls": 1,
                "low_edge_yield_extension_calls": 1,
                "shared_lib_pc_constraints": 1,
                "tautology_constraints": 1,
                "total_constraints_inspected": 3,
            })
            self.assertEqual(result["cases"][0]["llm_error_steps"], 2)
            self.assertEqual(result["cases"][0]["max_extension_arg_chars"], 200)
            self.assertEqual(result["summary"]["total_llm_error_steps"], 2)
            self.assertEqual(result["summary"]["cases_with_large_extension_args"], 1)
            rendered = output.read_text()
            self.assertNotIn("0x4000901234", rendered)
            self.assertNotIn("input(0) == 1", rendered)
            self.assertNotIn("deadbeef", rendered)
            self.assertNotIn("abababab", rendered)
            self.assertNotIn("unsafe param", rendered)
            self.assertNotIn("unsafe secret value", rendered)

    def test_optimizer_workspace_contains_only_curated_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-opt-workspace-") as temporary:
            root = Path(temporary)
            briefing = root / "briefing.json"
            briefing.write_text(json.dumps({"schema_version": 1, "cases": []}))
            workspace = prepare_optimizer_workspace(
                BASELINE, briefing, root / "optimizer-workspace",
                optimizer_prompt=REPO_ROOT / "aci-evolution" / "aci_evolution" / "optimizer" / "prompt.md",
            )
            self.assertTrue((workspace / "parent" / "aci_interface" / "__init__.py").is_file())
            self.assertTrue((workspace / "candidate" / "aci_interface" / "__init__.py").is_file())
            self.assertTrue((workspace / "development-briefing.json").is_file())
            self.assertFalse(list(workspace.rglob("reference.json")))
            self.assertFalse(list(workspace.rglob("task.json")))

    def test_candidate_patch_is_scoped_and_matches_proposal_manifest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-candidate-test-") as temporary:
            root = Path(temporary)
            candidate = root / "candidate"
            shutil.copytree(BASELINE, candidate)
            (candidate / "README.md").write_text("A general candidate interface note.\n")
            parent_hash = interface_hash(REPO_ROOT, BASELINE)
            (candidate / "proposal.json").write_text(json.dumps({
                "parent_interface_hash": parent_hash,
                "hypothesis": "A shorter guide may reduce redundant discovery calls.",
                "operator": "extract",
                "evidence": ["dev_001: repeated discovery sequence"],
                "modified_files": ["README.md"],
                "expected_effect": "Reduce repeated tool discovery on unseen tasks.",
                "risks": ["Less context may omit useful details."],
                "tests": ["review candidate documentation"],
            }))
            result = validate_candidate(BASELINE, candidate,
                                       expected_parent_hash=parent_hash,
                                       actual_parent_hash=parent_hash)
            self.assertEqual(result["changed_files"], ["README.md"])
            runtime = materialize_runtime_bundle(candidate, root / "runtime")
            self.assertTrue((runtime / "README.md").is_file())
            self.assertFalse((runtime / "proposal.json").exists())
            self.assertFalse((runtime / "tests").exists())
            (candidate / "grader.py").write_text("pass\n")
            with self.assertRaisesRegex(ValueError, "protected path"):
                validate_candidate(BASELINE, candidate,
                                   expected_parent_hash=parent_hash,
                                   actual_parent_hash=parent_hash)


if __name__ == "__main__":
    unittest.main()

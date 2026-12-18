from __future__ import annotations

import unittest

from aci_evolution.optimizer.acceptance import decide_candidate


def _batch(interface: str, successes: list[bool], *, wall: float = 100.0,
           status: str = "completed", model: str = "fixed-model") -> dict:
    runs = []
    for index, success in enumerate(successes, start=1):
        task_id = f"dev_{index:03d}"
        runs.append({
            "run_id": f"{interface}-{task_id}",
            "task_id": task_id,
            "interface_hash": interface,
            "binary_sha256": f"{index:064x}",
            "model": model,
            "time_limit_s": 900,
            "token_budget": None,
            "status": status,
            "wall_time_s": wall / len(successes),
            "api_call_count": 10,
            "api_error_count": 1,
            "input_tokens": 100,
            "output_tokens": 20,
            "grade": {"status": "success", "success": True} if success
                     else {"status": "wrong_input", "success": False},
        })
    return {"max_runs": len(successes), "runs": runs}


class AcceptancePolicyTest(unittest.TestCase):
    def test_accepts_more_successes_without_regressing_incumbent_success(self) -> None:
        incumbent = _batch("a" * 64, [True, False])
        candidate = _batch("b" * 64, [True, True])
        result = decide_candidate(incumbent, candidate)
        self.assertEqual(result["decision"], "accept")
        self.assertEqual(result["paired_transitions"]["failure_to_success"], ["dev_002"])

    def test_rejects_equal_rate_with_a_success_regression(self) -> None:
        incumbent = _batch("a" * 64, [True, False], wall=100)
        candidate = _batch("b" * 64, [False, True], wall=1)
        result = decide_candidate(incumbent, candidate)
        self.assertEqual(result["decision"], "reject")
        self.assertEqual(result["reason"], "candidate regressed an incumbent success")

    def test_accepts_equal_success_with_preregistered_wall_improvement(self) -> None:
        incumbent = _batch("a" * 64, [True, False], wall=100)
        candidate = _batch("b" * 64, [True, False], wall=89)
        self.assertEqual(decide_candidate(incumbent, candidate)["decision"], "accept")

    def test_defers_when_an_arm_has_an_infrastructure_error(self) -> None:
        incumbent = _batch("a" * 64, [True])
        candidate = _batch("b" * 64, [True], status="error")
        self.assertEqual(decide_candidate(incumbent, candidate)["decision"], "defer")

    def test_rejects_different_model_settings(self) -> None:
        incumbent = _batch("a" * 64, [True])
        candidate = _batch("b" * 64, [True], model="different-model")
        with self.assertRaisesRegex(ValueError, "different model"):
            decide_candidate(incumbent, candidate)

    def test_defers_on_mcp_transport_error_and_rejects_dynamiq_skip(self) -> None:
        incumbent = _batch("a" * 64, [True], wall=100)
        candidate = _batch("b" * 64, [True], wall=50)
        candidate["runs"][0]["mcp_transport_error_count"] = 2
        res = decide_candidate(incumbent, candidate)
        self.assertEqual(res["decision"], "defer")
        self.assertTrue(any("mcp_transport_error" in item for item in res["infrastructure_errors"]))

        incumbent2 = _batch("a" * 64, [True], wall=100)
        incumbent2["runs"][0]["dynamiq_used"] = True
        candidate2 = _batch("b" * 64, [True], wall=50)
        candidate2["runs"][0]["dynamiq_used"] = False
        res2 = decide_candidate(incumbent2, candidate2)
        self.assertEqual(res2["decision"], "reject")
        self.assertIn("skipped Dynamiq", res2["reason"])


if __name__ == "__main__":
    unittest.main()

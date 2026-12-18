"""Unit tests for the Dynamiq ACI concolic search and probe extensions."""

from __future__ import annotations

import unittest

from aci_interface import call_tool, mcp_tools


class _SessionTimeoutError(TimeoutError):
    """Simulated AnalysisSession timeout error."""


class _MockSequentialSession:
    """Mock AnalysisSession for sequential checks with optional pre-guards and sliding window."""

    def __init__(
        self,
        expected: bytes,
        *,
        pre_guards: int = 0,
        target_addr: str = "0x401999",
        avoid_addr: str = "0x401eee",
        require_newline: bool = False,
    ) -> None:
        self.expected = expected
        self.pre_guards = pre_guards
        self.target_addr = target_addr
        self.avoid_addr = avoid_addr
        self.require_newline = require_newline
        self._stdin = b""
        self._constraints: list[dict] = []
        self._solve_map: dict[str, dict] = {}
        self.solve_calls = 0

    def start(self, target: str, args=None, cwd=None) -> dict:
        self._stdin = b""
        self._constraints = []
        self._solve_map = {}
        return {"ok": True, "command": "start", "result": {"target": target}, "state": {"status": "paused"}}

    def close(self) -> dict:
        return {"ok": True, "command": "close", "result": {}, "state": {"status": "closed"}}

    def write_stdin(self, data: bytes | str, symbolic: bool = False) -> dict:
        self._stdin = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        return {"ok": True, "command": "write_stdin", "result": {"length": len(self._stdin)}, "state": {"status": "paused"}}

    def break_at_addresses(self, addresses: list[str], timeout: float = 5.0) -> dict:
        trace: list[dict] = []
        self._solve_map = {}

        # Optional pre-guards already satisfied by zero-filled seed (to test avoiding useless flips).
        for g in range(self.pre_guards):
            label = f"g{g}"
            pc = hex(0x401000 + g * 4)
            ok = g < len(self._stdin) and self._stdin[g] != 0xFF
            trace.append(
                {
                    "label": label,
                    "pc": pc,
                    "taken": ok,
                    "expression": f"stdin[{g}] != 0xff",
                }
            )
            self._solve_map[label] = {
                "status": "sat",
                "assignments": [{"offset": g, "value": 0xFF if ok else 0x00}],
            }
            if not ok:
                self._constraints = list(reversed(trace))
                return {
                    "ok": True,
                    "command": "break_at_addresses",
                    "result": {"matched": True, "matched_address": self.avoid_addr},
                    "state": {"status": "paused", "pc": self.avoid_addr},
                }

        if self.require_newline and not self._stdin.endswith(b"\n"):
            self._constraints = list(reversed(trace))
            raise _SessionTimeoutError("timed out waiting for newline")

        # Sequential byte checks after pre_guards.
        for idx, want in enumerate(self.expected):
            off = self.pre_guards + idx
            label = f"c{idx}"
            pc = hex(0x401200 + idx * 4)
            got = self._stdin[off] if off < len(self._stdin) else 0
            ok = got == want
            trace.append(
                {
                    "label": label,
                    "pc": pc,
                    "taken": ok,
                    "expression": f"stdin[{off}] == {hex(want)}",
                }
            )
            self._solve_map[label] = {
                "status": "sat",
                "assignments": [{"offset": off, "value": want if not ok else (want ^ 1)}],
            }
            if not ok:
                self._constraints = list(reversed(trace))
                return {
                    "ok": True,
                    "command": "break_at_addresses",
                    "result": {"matched": True, "matched_address": self.avoid_addr},
                    "state": {"status": "paused", "pc": self.avoid_addr},
                }

        self._constraints = list(reversed(trace))
        return {
            "ok": True,
            "command": "break_at_addresses",
            "result": {"matched": True, "matched_address": self.target_addr},
            "state": {"status": "paused", "pc": self.target_addr},
        }

    def recent_path_constraints(self, limit: int = 16) -> dict:
        return {
            "ok": True,
            "command": "recent_path_constraints",
            "result": {"constraints": self._constraints[:limit]},
            "state": {"status": "paused"},
        }

    def solve_path_constraint(self, label: str, negate: bool = True) -> dict:
        self.solve_calls += 1
        res = self._solve_map.get(label, {"status": "unsat", "assignments": []})
        return {"ok": True, "command": "solve_path_constraint", "result": res, "state": {"status": "paused"}}

    def get_state(self) -> dict:
        return {"ok": True, "command": "get_state", "result": {"status": "paused"}, "state": {"status": "paused"}}


class _MockNonShortCircuitSession:
    """Mock session evaluating all N byte checks before deciding pass/fail (fixed depth)."""

    def __init__(self, expected: bytes, target_addr: str = "0x402999", avoid_addr: str = "0x402eee") -> None:
        self.expected = expected
        self.target_addr = target_addr
        self.avoid_addr = avoid_addr
        self._stdin = b""
        self._constraints: list[dict] = []
        self._solve_map: dict[str, dict] = {}

    def start(self, target: str, args=None, cwd=None) -> dict:
        return {"ok": True, "command": "start", "result": {"target": target}, "state": {"status": "paused"}}

    def close(self) -> dict:
        return {"ok": True, "command": "close", "result": {}, "state": {"status": "closed"}}

    def write_stdin(self, data: bytes | str, symbolic: bool = False) -> dict:
        self._stdin = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        return {"ok": True, "command": "write_stdin", "result": {}, "state": {"status": "paused"}}

    def break_at_addresses(self, addresses: list[str], timeout: float = 5.0) -> dict:
        trace: list[dict] = []
        self._solve_map = {}
        mismatches = 0
        for idx, want in enumerate(self.expected):
            got = self._stdin[idx] if idx < len(self._stdin) else 0
            ok = got == want
            if not ok:
                mismatches += 1
            label = f"m{idx}"
            trace.append(
                {
                    "label": label,
                    "pc": "0x402100",
                    "taken": ok,
                    "expression": f"stdin[{idx}] == {hex(want)}",
                }
            )
            self._solve_map[label] = {
                "status": "sat",
                "assignments": [{"offset": idx, "value": want if not ok else (want ^ 1)}],
            }
        self._constraints = list(reversed(trace))
        addr = self.target_addr if mismatches == 0 else self.avoid_addr
        return {
            "ok": True,
            "command": "break_at_addresses",
            "result": {"matched": True, "matched_address": addr},
            "state": {"status": "paused", "pc": addr},
        }

    def recent_path_constraints(self, limit: int = 16) -> dict:
        return {
            "ok": True,
            "command": "recent_path_constraints",
            "result": {"constraints": self._constraints[:limit]},
            "state": {"status": "paused"},
        }

    def solve_path_constraint(self, label: str, negate: bool = True) -> dict:
        res = self._solve_map.get(label, {"status": "unsat", "assignments": []})
        return {"ok": True, "command": "solve_path_constraint", "result": res, "state": {"status": "paused"}}

    def get_state(self) -> dict:
        return {"ok": True, "command": "get_state", "result": {"status": "paused"}, "state": {"status": "paused"}}


class AciInterfaceTests(unittest.TestCase):
    def test_mcp_tools_schema(self) -> None:
        tools = mcp_tools()
        names = [t["name"] for t in tools]
        self.assertEqual(names, ["aci_concolic_search", "aci_probe_stdin"])
        for tool in tools:
            self.assertTrue(tool["name"].startswith("aci_"))
            self.assertIn("inputSchema", tool)

    def test_saturated_depth_makes_forward_progress_without_solve_thrashing(self) -> None:
        expected = bytes(range(0x11, 0x1D))  # 12 sequential checks
        session = _MockSequentialSession(expected, pre_guards=3)
        res = call_tool(
            "aci_concolic_search",
            {
                "target": "/bin/mock_sat",
                "target_addresses": ["0x401999"],
                "avoid_addresses": ["0x401eee"],
                "input_length": 15,
                "constraint_limit": 4,  # Forces sliding-window saturation well before 15 checks.
                "max_iterations": 30,
                "max_solves": 30,
            },
            session,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["reached"])
        self.assertEqual(res["matched_address"], "0x401999")
        self.assertEqual(bytes.fromhex(res["input_hex"])[3:], expected)
        self.assertGreater(res["stats"]["saturated_runs"], 0)
        # Adaptive branching + local prefix_sig should keep solves tight (~1 per check).
        self.assertLessEqual(res["stats"]["solves"], len(expected) + 2)
        self.assertLessEqual(res["stats"]["iterations"], len(expected) + 2)

    def test_adaptive_branching_avoids_wasted_guard_solves(self) -> None:
        expected = b"SECRET01"
        session = _MockSequentialSession(expected, pre_guards=6)
        res = call_tool(
            "aci_concolic_search",
            {
                "target": "/bin/mock_guards",
                "target_addresses": ["0x401999"],
                "avoid_addresses": ["0x401eee"],
                "input_length": 14,
                "max_flips_per_run": 4,
            },
            session,
        )
        self.assertTrue(res["reached"])
        self.assertEqual(bytes.fromhex(res["input_hex"])[6:], expected)
        # Should solve only 1 newest constraint per forward step, not 4 per step.
        self.assertEqual(res["stats"]["solves"], len(expected))
        self.assertEqual(res["stats"]["iterations"], len(expected) + 1)

    def test_disjoint_merge_accelerates_non_short_circuit_checks(self) -> None:
        expected = b"ABCDEFGH"
        session = _MockNonShortCircuitSession(expected)
        res = call_tool(
            "aci_concolic_search",
            {
                "target": "/bin/mock_nonshort",
                "target_addresses": ["0x402999"],
                "avoid_addresses": ["0x402eee"],
                "input_length": 8,
                "max_flips_per_run": 3,
                "max_iterations": 15,
            },
            session,
        )
        self.assertTrue(res["reached"])
        self.assertEqual(bytes.fromhex(res["input_hex"]), expected)
        self.assertGreater(res["stats"]["merged_candidates"], 0)
        # Merging should reach 8-byte target in fewer than 8+1 iterations.
        self.assertLess(res["stats"]["iterations"], len(expected) + 1)

    def test_timeout_newline_recovery_after_initial_guards(self) -> None:
        expected = b"HI"
        session = _MockSequentialSession(expected, pre_guards=2, require_newline=True)
        res = call_tool(
            "aci_concolic_search",
            {
                "target": "/bin/mock_nl",
                "target_addresses": ["0x401999"],
                "avoid_addresses": ["0x401eee"],
                "input_length": 4,
                "append_newline": False,
                "max_iterations": 12,
            },
            session,
        )
        self.assertTrue(res["reached"])
        found = bytes.fromhex(res["input_hex"])
        self.assertTrue(found.endswith(b"\n"))
        self.assertEqual(found[2:4], expected)
        self.assertGreaterEqual(res["stats"]["timeouts"], 1)

    def test_probe_stdin_and_use_last_best(self) -> None:
        expected = b"OK"
        session = _MockSequentialSession(expected, pre_guards=0)
        search_res = call_tool(
            "aci_concolic_search",
            {
                "target": "/bin/mock_probe",
                "target_addresses": ["0x401999"],
                "avoid_addresses": ["0x401eee"],
                "input_length": 2,
            },
            session,
        )
        self.assertTrue(search_res["reached"])
        probe_res = call_tool(
            "aci_probe_stdin",
            {
                "target": "/bin/mock_probe",
                "addresses": ["0x401999", "0x401eee"],
                "use_last_best": True,
            },
            session,
        )
        self.assertTrue(probe_res["ok"])
        self.assertTrue(probe_res["matched"])
        self.assertEqual(probe_res["matched_address"], "0x401999")
        self.assertEqual(bytes.fromhex(probe_res["input_hex"]), expected)


if __name__ == "__main__":
    unittest.main()

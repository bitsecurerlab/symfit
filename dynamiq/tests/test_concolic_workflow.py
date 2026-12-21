"""Unit tests for the Dynamiq ACI concolic search and probe extensions."""

from __future__ import annotations

import unittest

from dynamiq.workflows import call_workflow_tool as call_tool, workflow_tool_specs as mcp_tools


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
        self.assertEqual(names, ["concolic_search", "probe_target"])
        for tool in tools:
            self.assertIn("inputSchema", tool)

    def test_saturated_depth_makes_forward_progress_without_solve_thrashing(self) -> None:
        expected = bytes(range(0x11, 0x1D))  # 12 sequential checks
        session = _MockSequentialSession(expected, pre_guards=3)
        res = call_tool(
            "concolic_search",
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
            "concolic_search",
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
            "concolic_search",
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
            "concolic_search",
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

    def test_probe_target_and_use_last_best(self) -> None:
        expected = b"OK"
        session = _MockSequentialSession(expected, pre_guards=0)
        search_res = call_tool(
            "concolic_search",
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
            "probe_target",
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
        self.assertEqual(probe_res["app_constraint_count"], len(expected))
        self.assertEqual(probe_res["library_constraint_count"], 0)

    def test_filters_shared_library_tautology_and_duplicate_label_constraints(self) -> None:
        class _PollutedSession(_MockSequentialSession):
            def break_at_addresses(self, addresses: list[str], timeout: float = 5.0) -> dict:
                resp = super().break_at_addresses(addresses, timeout=timeout)
                polluted: list[dict] = []
                # Inject shared-library (libc/malloc), tautology, and duplicate-label noise.
                polluted.append(
                    {
                        "label": "lib_malloc_1",
                        "pc": "0x7ffff7a12340",
                        "taken": True,
                        "expression": "stdin[0] != 0x00",
                    }
                )
                polluted.append(
                    {
                        "label": "taut_1",
                        "pc": "0x401050",
                        "taken": True,
                        "expression": "(= #x00 #x00)",
                    }
                )
                polluted.append(
                    {
                        "label": "taut_2",
                        "pc": "0x401054",
                        "taken": True,
                        "expression": "stdin[0] == stdin[0]",
                    }
                )
                for c in self._constraints:
                    polluted.append(c)
                    # Duplicate label within the same trace.
                    polluted.append(dict(c))
                self._constraints = polluted
                return resp

        expected = b"ABCD"
        session = _PollutedSession(expected, pre_guards=0)
        probe_res = call_tool(
            "probe_target",
            {
                "target": "/bin/mock_polluted",
                "addresses": ["0x401999", "0x401eee"],
                "input_length": 4,
            },
            session,
        )
        self.assertEqual(probe_res["app_constraint_count"], 1)
        self.assertEqual(probe_res["library_constraint_count"], 1)
        self.assertEqual(probe_res["filtered_tautology_constraints"], 2)
        self.assertEqual(probe_res["filtered_duplicate_labels"], 1)

        res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_polluted",
                "target_addresses": ["0x401999"],
                "avoid_addresses": ["0x401eee"],
                "input_length": 4,
                "max_iterations": 15,
                "max_solves": 15,
            },
            session,
        )
        self.assertTrue(res["reached"])
        self.assertEqual(bytes.fromhex(res["input_hex"]), expected)
        self.assertEqual(res["stats"]["solves"], len(expected))
        self.assertGreater(res["stats"]["filtered_library_constraints"], 0)
        self.assertGreater(res["stats"]["filtered_tautology_constraints"], 0)
        self.assertGreater(res["stats"]["filtered_duplicate_labels"], 0)

    def test_falls_back_to_library_constraints_when_no_app_constraints(self) -> None:
        class _LibOnlySession(_MockSequentialSession):
            def break_at_addresses(self, addresses: list[str], timeout: float = 5.0) -> dict:
                resp = super().break_at_addresses(addresses, timeout=timeout)
                # Move all constraint PCs into libc address space (e.g., strcmp).
                for idx, c in enumerate(self._constraints):
                    c["pc"] = hex(0x7FFFF7B01000 + idx * 4)
                return resp

        expected = b"KEY"
        session = _LibOnlySession(expected, pre_guards=0)
        res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_libc_strcmp",
                "target_addresses": ["0x401999"],
                "avoid_addresses": ["0x401eee"],
                "input_length": 3,
                "max_iterations": 12,
                "max_solves": 12,
            },
            session,
        )
        self.assertTrue(res["reached"])
        self.assertEqual(bytes.fromhex(res["input_hex"]), expected)
        self.assertGreater(res["stats"]["lib_fallback_runs"], 0)

    def test_loop_trap_diversity_escapes_deep_non_target_loop(self) -> None:
        class _LoopTrapSession:
            def __init__(self) -> None:
                self._stdin = b""
                self._constraints: list[dict] = []
                self._solve_map: dict[str, dict] = {}

            def start(self, target: str, args=None, cwd=None) -> dict:
                return {"ok": True, "command": "start", "result": {}, "state": {"status": "paused"}}

            def close(self) -> dict:
                return {"ok": True, "command": "close", "result": {}, "state": {"status": "closed"}}

            def write_stdin(self, data: bytes | str, symbolic: bool = False) -> dict:
                self._stdin = data.encode("utf-8") if isinstance(data, str) else bytes(data)
                return {"ok": True, "command": "write_stdin", "result": {}, "state": {"status": "paused"}}

            def break_at_addresses(self, addresses: list[str], timeout: float = 5.0) -> dict:
                trace: list[dict] = []
                self._solve_map = {}
                b0 = self._stdin[0] if len(self._stdin) > 0 else 0
                is_target_branch = b0 == 0x42
                trace.append(
                    {
                        "label": "branch_0",
                        "pc": "0x401100",
                        "taken": is_target_branch,
                        "expression": "stdin[0] == 0x42",
                    }
                )
                self._solve_map["branch_0"] = {
                    "status": "sat",
                    "assignments": [{"offset": 0, "value": 0x42 if not is_target_branch else 0x00}],
                }

                if not is_target_branch:
                    # Deep non-target loop at a single PC (0x401500) with 25 iterations.
                    for i in range(1, 26):
                        lbl = f"loop_{i}"
                        val = self._stdin[i] if i < len(self._stdin) else 0
                        trace.append(
                            {
                                "label": lbl,
                                "pc": "0x401500",
                                "taken": val == 0,
                                "expression": f"stdin[{i}] == 0x00",
                            }
                        )
                        self._solve_map[lbl] = {
                            "status": "sat",
                            "assignments": [{"offset": i, "value": 1 if val == 0 else 0}],
                        }
                    self._constraints = list(reversed(trace))
                    return {
                        "ok": True,
                        "command": "break_at_addresses",
                        "result": {"matched": True, "matched_address": "0x401eee"},
                        "state": {"status": "paused", "pc": "0x401eee"},
                    }

                # Target branch: 2 quick sequential checks after branch_0.
                for idx, want in enumerate((0x55, 0xAA), start=1):
                    lbl = f"win_{idx}"
                    got = self._stdin[idx] if idx < len(self._stdin) else 0
                    ok = got == want
                    trace.append(
                        {
                            "label": lbl,
                            "pc": hex(0x401600 + idx * 4),
                            "taken": ok,
                            "expression": f"stdin[{idx}] == {hex(want)}",
                        }
                    )
                    self._solve_map[lbl] = {
                        "status": "sat",
                        "assignments": [{"offset": idx, "value": want if not ok else 0}],
                    }
                    if not ok:
                        self._constraints = list(reversed(trace))
                        return {
                            "ok": True,
                            "command": "break_at_addresses",
                            "result": {"matched": True, "matched_address": "0x401eee"},
                            "state": {"status": "paused", "pc": "0x401eee"},
                        }

                self._constraints = list(reversed(trace))
                return {
                    "ok": True,
                    "command": "break_at_addresses",
                    "result": {"matched": True, "matched_address": "0x401999"},
                    "state": {"status": "paused", "pc": "0x401999"},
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

        session = _LoopTrapSession()
        res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_loop_trap",
                "target_addresses": ["0x401999"],
                "avoid_addresses": ["0x401eee"],
                "input_length": 28,
                "max_iterations": 20,
                "max_solves": 20,
            },
            session,
        )
        self.assertTrue(res["reached"])
        found = bytes.fromhex(res["input_hex"])
        self.assertEqual(found[:3], bytes([0x42, 0x55, 0xAA]))
        self.assertLessEqual(res["stats"]["iterations"], 12)

    def test_persistent_unsat_pc_circuit_breaker_pivots_to_solvable_branch(self) -> None:
        class _UnsatLoopSession:
            def __init__(self) -> None:
                self._stdin = b""
                self._constraints: list[dict] = []

            def start(self, target: str, args=None, cwd=None) -> dict:
                return {"ok": True, "command": "start", "result": {}, "state": {"status": "paused"}}

            def close(self) -> dict:
                return {"ok": True, "command": "close", "result": {}, "state": {"status": "closed"}}

            def write_stdin(self, data: bytes | str, symbolic: bool = False) -> dict:
                self._stdin = data.encode("utf-8") if isinstance(data, str) else bytes(data)
                return {"ok": True, "command": "write_stdin", "result": {}, "state": {"status": "paused"}}

            def break_at_addresses(self, addresses: list[str], timeout: float = 5.0) -> dict:
                b0 = self._stdin[0] if len(self._stdin) > 0 else 0
                if b0 == 0x7A:
                    self._constraints = []
                    return {
                        "ok": True,
                        "command": "break_at_addresses",
                        "result": {"matched": True, "matched_address": "0x401999"},
                        "state": {"status": "paused", "pc": "0x401999"},
                    }
                trace = [
                    {
                        "label": "solvable_root",
                        "pc": "0x401100",
                        "taken": False,
                        "expression": "stdin[0] == 0x7a",
                    }
                ]
                for i in range(12):
                    trace.append(
                        {
                            "label": f"unsat_{i}",
                            "pc": "0x401700",
                            "taken": True,
                            "expression": f"hash(stdin[{i}]) == 0xdead",
                        }
                    )
                self._constraints = list(reversed(trace))
                return {
                    "ok": True,
                    "command": "break_at_addresses",
                    "result": {"matched": True, "matched_address": "0x401eee"},
                    "state": {"status": "paused", "pc": "0x401eee"},
                }

            def recent_path_constraints(self, limit: int = 16) -> dict:
                return {
                    "ok": True,
                    "command": "recent_path_constraints",
                    "result": {"constraints": self._constraints[:limit]},
                    "state": {"status": "paused"},
                }

            def solve_path_constraint(self, label: str, negate: bool = True) -> dict:
                if label == "solvable_root":
                    res = {"status": "sat", "assignments": [{"offset": 0, "value": 0x7A}]}
                else:
                    res = {"status": "unsat", "assignments": []}
                return {"ok": True, "command": "solve_path_constraint", "result": res, "state": {"status": "paused"}}

            def get_state(self) -> dict:
                return {"ok": True, "command": "get_state", "result": {"status": "paused"}, "state": {"status": "paused"}}

        session = _UnsatLoopSession()
        res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_unsat",
                "target_addresses": ["0x401999"],
                "avoid_addresses": ["0x401eee"],
                "input_length": 12,
                "max_iterations": 10,
                "max_solves": 20,
            },
            session,
        )
        self.assertTrue(res["reached"])
        self.assertEqual(bytes.fromhex(res["input_hex"])[0], 0x7A)
        self.assertLessEqual(res["stats"]["unsat_solves"], 6)
        self.assertGreater(res["stats"]["unsat_pc_skips"], 0)

    def test_dual_queue_explore_and_new_edge_lift_reaches_shallow_state_branch(self) -> None:
        class _StateMachineSession:
            """Deep decoy subtree at b[0]==1 (many distinct PCs), real target at (3, 5, 1)."""

            def __init__(self) -> None:
                self._stdin = b""
                self._constraints: list[dict] = []
                self._solve_map: dict[str, dict] = {}

            def start(self, target: str, args=None, cwd=None) -> dict:
                return {"ok": True, "command": "start", "result": {}, "state": {"status": "paused"}}

            def close(self) -> dict:
                return {"ok": True, "command": "close", "result": {}, "state": {"status": "closed"}}

            def write_stdin(self, data: bytes | str, symbolic: bool = False) -> dict:
                self._stdin = data.encode("utf-8") if isinstance(data, str) else bytes(data)
                return {"ok": True, "command": "write_stdin", "result": {}, "state": {"status": "paused"}}

            def break_at_addresses(self, addresses: list[str], timeout: float = 5.0) -> dict:
                b0 = self._stdin[0] if len(self._stdin) > 0 else 0
                b1 = self._stdin[1] if len(self._stdin) > 1 else 0
                b2 = self._stdin[2] if len(self._stdin) > 2 else 0
                trace: list[dict] = []
                self._solve_map = {}

                if b0 == 0:
                    trace.append({"label": "g0", "pc": "0x401100", "taken": True, "expression": "b0 == 0"})
                    self._solve_map["g0"] = {"status": "sat", "assignments": [{"offset": 0, "value": 1}]}
                elif b0 == 1:
                    trace.append({"label": "g0", "pc": "0x401100", "taken": False, "expression": "b0 == 0"})
                    self._solve_map["g0"] = {"status": "sat", "assignments": [{"offset": 0, "value": 0}]}
                    trace.append({"label": "s0_1", "pc": "0x401200", "taken": True, "expression": "b0 == 1"})
                    self._solve_map["s0_1"] = {"status": "sat", "assignments": [{"offset": 0, "value": 3}]}
                    # Deep multi-PC decoy chain under b0 == 1 (deeper than target branch).
                    for i in range(1, 6):
                        lbl = f"decoy_{i}"
                        val = self._stdin[i] if i < len(self._stdin) else 0
                        trace.append({"label": lbl, "pc": hex(0x402000 + i * 8), "taken": val == 0, "expression": f"b[{i}] == 0"})
                        self._solve_map[lbl] = {"status": "sat", "assignments": [{"offset": i, "value": 1 if val == 0 else 0}]}
                elif b0 == 3:
                    trace.append({"label": "g0", "pc": "0x401100", "taken": False, "expression": "b0 == 0"})
                    self._solve_map["g0"] = {"status": "sat", "assignments": [{"offset": 0, "value": 0}]}
                    trace.append({"label": "s0_3", "pc": "0x401208", "taken": True, "expression": "b0 == 3"})
                    self._solve_map["s0_3"] = {"status": "sat", "assignments": [{"offset": 0, "value": 2}]}
                    trace.append({"label": "s1_5", "pc": "0x401300", "taken": b1 == 5, "expression": "b1 == 5"})
                    self._solve_map["s1_5"] = {"status": "sat", "assignments": [{"offset": 1, "value": 5 if b1 != 5 else 0}]}
                    if b1 == 5:
                        trace.append({"label": "s2_1", "pc": "0x401400", "taken": b2 == 1, "expression": "b2 == 1"})
                        self._solve_map["s2_1"] = {"status": "sat", "assignments": [{"offset": 2, "value": 1 if b2 != 1 else 0}]}
                        if b2 == 1:
                            self._constraints = list(reversed(trace))
                            return {
                                "ok": True,
                                "command": "break_at_addresses",
                                "result": {"matched": True, "matched_address": "0x401999"},
                                "state": {"status": "paused", "pc": "0x401999"},
                            }

                self._constraints = list(reversed(trace))
                return {
                    "ok": True,
                    "command": "break_at_addresses",
                    "result": {"matched": True, "matched_address": "0x401eee"},
                    "state": {"status": "paused", "pc": "0x401eee"},
                }

            def recent_path_constraints(self, limit: int = 16) -> dict:
                return {"ok": True, "command": "recent_path_constraints", "result": {"constraints": self._constraints[:limit]}, "state": {"status": "paused"}}

            def solve_path_constraint(self, label: str, negate: bool = True) -> dict:
                res = self._solve_map.get(label, {"status": "unsat", "assignments": []})
                return {"ok": True, "command": "solve_path_constraint", "result": res, "state": {"status": "paused"}}

            def get_state(self) -> dict:
                return {"ok": True, "command": "get_state", "result": {"status": "paused"}, "state": {"status": "paused"}}

        session = _StateMachineSession()
        res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_sm",
                "target_addresses": ["0x401999"],
                "avoid_addresses": ["0x401eee"],
                "input_length": 12,
                "max_iterations": 25,
                "max_solves": 40,
            },
            session,
        )
        self.assertTrue(res["reached"])
        self.assertEqual(bytes.fromhex(res["input_hex"])[:3], bytes([3, 5, 1]))
        self.assertGreater(res["stats"]["explore_pops"], 0)

    def test_close_stdin_called_and_solve_errors_tracked(self) -> None:
        class _CloseAndErrorSession:
            def __init__(self) -> None:
                self.close_stdin_calls = 0

            def start(self, target: str, args=None, cwd=None) -> dict:
                return {"ok": True, "command": "start", "result": {"target": target}, "state": {"status": "paused"}}

            def close(self) -> dict:
                return {"ok": True, "command": "close", "result": {}, "state": {"status": "closed"}}

            def write_stdin(self, data: bytes, symbolic: bool = False) -> dict:
                return {"ok": True, "command": "write_stdin", "result": {"written": len(data)}, "state": {"status": "paused"}}

            def close_stdin(self) -> dict:
                self.close_stdin_calls += 1
                return {"ok": True, "command": "close_stdin", "result": {"closed": True}, "state": {"status": "paused"}}

            def break_at_addresses(self, addresses, timeout: float = 5.0) -> dict:
                return {
                    "ok": True,
                    "command": "break_at_addresses",
                    "result": {"matched": False, "matched_address": None},
                    "state": {"status": "paused", "pc": "0x401000"},
                }

            def recent_path_constraints(self, limit: int = 16) -> dict:
                return {
                    "ok": True,
                    "command": "recent_path_constraints",
                    "result": {
                        "constraints": [
                            {"label": "0x504", "pc": "0x401200", "taken": True, "expression": "(input(0) == 0)"}
                        ]
                    },
                    "state": {"status": "paused"},
                }

            def solve_path_constraint(self, label: str, negate: bool = True) -> dict:
                raise RuntimeError("solver_unknown: solver returned unknown")

            def get_state(self) -> dict:
                return {"ok": True, "command": "get_state", "result": {"status": "paused"}, "state": {"status": "paused"}}

        session = _CloseAndErrorSession()
        probe_default = call_tool(
            "probe_target",
            {"target": "/bin/mock_eof", "addresses": ["0x401999"], "input_length": 4},
            session,
        )
        self.assertTrue(probe_default["ok"])
        self.assertEqual(session.close_stdin_calls, 1)

        call_tool(
            "probe_target",
            {"target": "/bin/mock_eof", "addresses": ["0x401999"], "input_length": 4, "close_stdin": False},
            session,
        )
        self.assertEqual(session.close_stdin_calls, 1)

        search_res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_eof",
                "target_addresses": ["0x401999"],
                "input_length": 4,
                "max_iterations": 4,
                "max_solves": 4,
            },
            session,
        )
        self.assertFalse(search_res["reached"])
        self.assertGreaterEqual(session.close_stdin_calls, 2)
        self.assertEqual(search_res["stats"]["solve_errors"], 1)
        self.assertIn("solver returned unknown", search_res["last_solve_error"])

    def test_mid_execution_intermediate_buffer_symbolization(self) -> None:
        class _DecodedBufferSession:
            def __init__(self) -> None:
                self._stdin = b""
                self._buf = bytearray(b"\x00\x00\x00\x00")
                self._sym_base = 0
                self._buf_addr = 0x7FFFF0001000
                self._constraints: list[dict] = []
                self._solve_map: dict[str, dict] = {}
                self.write_memory_calls = 0
                self.symbolize_memory_calls = 0
                self.symbolic_stdin_calls = 0

            def start(self, target: str, args=None, cwd=None) -> dict:
                self._buf = bytearray(b"\x11\x22\x33\x44")
                self._constraints = []
                self._solve_map = {}
                return {"ok": True, "command": "start", "result": {}, "state": {"status": "paused"}}

            def close(self) -> dict:
                return {"ok": True, "command": "close", "result": {}, "state": {"status": "closed"}}

            def write_stdin(self, data: bytes | str, symbolic: bool = False) -> dict:
                if symbolic:
                    self.symbolic_stdin_calls += 1
                self._stdin = data.encode("utf-8") if isinstance(data, str) else bytes(data)
                return {"ok": True, "command": "write_stdin", "result": {"written": len(self._stdin)}, "state": {"status": "paused"}}

            def close_stdin(self) -> dict:
                return {"ok": True, "command": "close_stdin", "result": {"closed": True}, "state": {"status": "paused"}}

            def get_registers(self) -> dict:
                return {
                    "ok": True,
                    "command": "get_registers",
                    "result": {
                        "registers": {
                            "rbp": hex(self._buf_addr + 0x40),
                            "rdi": hex(self._buf_addr),
                            "rsi": hex(0x7FFFF0002000),
                        }
                    },
                    "state": {"status": "paused"},
                }

            def read_memory(self, address: str, size: int) -> dict:
                addr_int = int(address, 16)
                if addr_int == 0x7FFFF0002008 and size == 8:
                    raw = self._buf_addr.to_bytes(8, "little")
                    return {"ok": True, "command": "read_memory", "result": {"address": address, "size": 8, "bytes": raw.hex()}, "state": {"status": "paused"}}
                return {
                    "ok": True,
                    "command": "read_memory",
                    "result": {"address": address, "size": size, "bytes": bytes(self._buf[:size]).hex()},
                    "state": {"status": "paused"},
                }

            def write_memory(self, address: str, data: bytes | str) -> dict:
                self.write_memory_calls += 1
                raw = bytes.fromhex(data) if isinstance(data, str) else bytes(data)
                self._buf[: len(raw)] = raw
                return {"ok": True, "command": "write_memory", "result": {"address": address, "written": len(raw)}, "state": {"status": "paused"}}

            def symbolize_memory(self, address: str, size: int, name: str | None = None) -> dict:
                self.symbolize_memory_calls += 1
                self._sym_base = 100
                return {
                    "ok": True,
                    "command": "symbolize_memory",
                    "result": {"address": address, "size": size, "base_offset": self._sym_base},
                    "state": {"status": "paused"},
                }

            def break_at_addresses(self, addresses: list[str], timeout: float = 5.0) -> dict:
                addrs = {int(a, 16) for a in addresses}
                # Stage 1: stop at post-decode breakpoint concretely (requires valid header b"ZLIB").
                if 0x401500 in addrs:
                    if self._stdin.startswith(b"ZLIB"):
                        return {
                            "ok": True,
                            "command": "break_at_addresses",
                            "result": {"matched": True, "matched_address": "0x401500"},
                            "state": {"status": "paused", "pc": "0x401500"},
                        }
                    return {
                        "ok": True,
                        "command": "break_at_addresses",
                        "result": {"matched": False, "matched_address": None},
                        "state": {"status": "exited"},
                    }

                # Stage 2: validate inner 4-byte buffer == b"OKAY".
                expected = b"OKAY"
                self._constraints = []
                self._solve_map = {}
                for i, want in enumerate(expected):
                    ok = self._buf[i] == want
                    lbl = f"buf_{i}_{self._buf[i]}"
                    self._constraints.append(
                        {
                            "label": lbl,
                            "pc": hex(0x401600 + i * 4),
                            "taken": ok,
                            "expression": f"buf[{i}] == {want}",
                        }
                    )
                    if not ok:
                        self._solve_map[lbl] = {
                            "status": "sat",
                            "assignments": [{"offset": self._sym_base + i, "value": want}],
                        }
                        self._constraints.reverse()
                        return {
                            "ok": True,
                            "command": "break_at_addresses",
                            "result": {"matched": False, "matched_address": None},
                            "state": {"status": "exited"},
                        }
                self._constraints.reverse()
                return {
                    "ok": True,
                    "command": "break_at_addresses",
                    "result": {"matched": True, "matched_address": "0x401999"},
                    "state": {"status": "paused", "pc": "0x401999"},
                }

            def recent_path_constraints(self, limit: int = 16) -> dict:
                return {
                    "ok": True,
                    "command": "recent_path_constraints",
                    "result": {"constraints": list(self._constraints[:limit])},
                    "state": {"status": "paused"},
                }

            def solve_path_constraint(self, label: str, negate: bool = True) -> dict:
                res = self._solve_map.get(label, {"status": "unsat", "assignments": []})
                return {"ok": True, "command": "solve_path_constraint", "result": res, "state": {"status": "paused"}}

            def get_state(self) -> dict:
                return {"ok": True, "command": "get_state", "result": {"status": "paused"}, "state": {"status": "paused"}}

        session = _DecodedBufferSession()
        res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_decoded",
                "target_addresses": ["0x401999"],
                "seed_utf8": "ZLIB_ENVELOPE",
                "symbolize_at_address": "0x401500",
                "symbolize_buffer_register": "rbp-0x40",
                "symbolize_length": 4,
                "max_iterations": 12,
                "max_solves": 12,
            },
            session,
        )
        self.assertTrue(res["reached"])
        self.assertEqual(res["symbolize_mode"], "memory_buffer")
        self.assertEqual(res["buffer_address"], hex(0x7FFFF0001000))
        self.assertEqual(bytes.fromhex(res["solved_buffer_hex"]), b"OKAY")
        self.assertEqual(session.symbolic_stdin_calls, 0)
        self.assertGreaterEqual(session.symbolize_memory_calls, 5)
        self.assertGreaterEqual(session.write_memory_calls, 4)

        # Unified symbolize_buffer parameter supports register exprs, hex addresses, and pointer derefs.
        for buf_spec in ("rbp-0x40", hex(0x7FFFF0001000), "[rsi+8]"):
            sess2 = _DecodedBufferSession()
            res2 = call_tool(
                "concolic_search",
                {
                    "target": "/bin/mock_decoded",
                    "target_addresses": ["0x401999"],
                    "seed_utf8": "ZLIB_ENVELOPE",
                    "symbolize_at_address": "0x401500",
                    "symbolize_buffer": buf_spec,
                    "symbolize_length": 4,
                    "max_iterations": 12,
                    "max_solves": 12,
                },
                sess2,
            )
            self.assertTrue(res2["reached"])
            self.assertEqual(res2["buffer_address"], hex(0x7FFFF0001000))
            self.assertEqual(bytes.fromhex(res2["solved_buffer_hex"]), b"OKAY")

    def test_cfg_edge_distance_and_self_loop_early_exit(self) -> None:
        from pathlib import Path
        import tempfile
        from dynamiq.cfg import PersistentBinaryCFG

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = PersistentBinaryCFG(
                binary_path="/tmp/mock_cfg.elf",
                binary_sha256="deadbeef0001",
                cache_path=Path(tmpdir) / "deadbeef0001.json",
                rizin_bin=None,
                code_min=0x401000,
                code_max=0x401500,
                functions={
                    0x401000: {"offset": 0x401000, "size": 0x10, "name": "f0", "callrefs": [{"from": 0x401004, "to": 0x401100, "type": "CALL"}], "codexrefs": []},
                    0x401100: {"offset": 0x401100, "size": 0x20, "name": "f1", "callrefs": [], "codexrefs": []},
                    0x401200: {"offset": 0x401200, "size": 0x10, "name": "f2", "callrefs": [{"from": 0x401204, "to": 0x401300, "type": "CODE"}], "codexrefs": []},
                    0x401300: {"offset": 0x401300, "size": 0x10, "name": "f3", "callrefs": [{"from": 0x401304, "to": 0x401400, "type": "CODE"}], "codexrefs": []},
                    0x401400: {"offset": 0x401400, "size": 0x10, "name": "f4", "callrefs": [], "codexrefs": []},
                },
                blocks={
                    0x401000: [{"addr": 0x401000, "size": 0x10, "opaddr": 0x401009}],
                    0x401100: [
                        {"addr": 0x401100, "size": 0x8, "opaddr": 0x401106, "jump": 0x401110, "fail": 0x401108},
                        {"addr": 0x401108, "size": 0x8, "opaddr": 0x401108, "jump": 0x401200},
                        {"addr": 0x401110, "size": 0x8, "opaddr": 0x401110, "jump": 0x401100},
                    ],
                    0x401200: [{"addr": 0x401200, "size": 0x10, "opaddr": 0x401204, "jump": 0x401300}],
                    0x401300: [{"addr": 0x401300, "size": 0x10, "opaddr": 0x401304, "jump": 0x401400}],
                    0x401400: [{"addr": 0x401400, "size": 0x10, "opaddr": 0x401404}],
                },
            )
            fn_list, dist_map, max_dist, edge_dist = cfg.compute_distance_map({0x401400})

        self.assertEqual(max_dist, 4)
        self.assertEqual(dist_map[0x401400], 0)
        self.assertEqual(dist_map[0x401300], 1)
        self.assertEqual(dist_map[0x401200], 2)
        self.assertEqual(dist_map[0x401100], 3)
        self.assertEqual(dist_map[0x401000], 4)
        # At 401106 (je 401110): fallthrough jumps to 401200 (dist 2 -> 2000),
        # while taken loops back to 401100 and must cross 401106 again (2001).
        self.assertEqual(edge_dist[(0x401106, False)], 2000)
        self.assertEqual(edge_dist[(0x401106, True)], 2001)
        self.assertLess(edge_dist[(0x401106, False)], edge_dist[(0x401106, True)])

    def test_argument_normalization_and_neutral_hints(self) -> None:
        from dynamiq.workflows.concolic import _compute_workflow_hint, _normalize_workflow_arguments

        norm = _normalize_workflow_arguments(
            {
                "target": "./t.elf",
                "target_addresses": ("0x401000",),
                "args": "/tmp/in.bin",
                "seed_hex": "0x 41 42\n43",
                "avoid_addresses": None,
            }
        )
        self.assertEqual(norm["target_addresses"], ["0x401000"])
        self.assertEqual(norm["args"], ["/tmp/in.bin"])
        self.assertEqual(norm["seed_hex"], "414243")
        self.assertNotIn("avoid_addresses", norm)

        # Omitted on success.
        self.assertIsNone(_compute_workflow_hint("probe_target", {"matched": True, "app_constraint_count": 3}))
        self.assertIsNone(_compute_workflow_hint("concolic_search", {"reached": True, "stats": {"solves": 1}}))

        # Neutral diagnostic hints on misses.
        h_probe_pos = _compute_workflow_hint("probe_target", {"matched": False, "app_constraint_count": 5}, symbolic=True)
        self.assertIn("concolic_search", h_probe_pos or "")
        h_probe_zero = _compute_workflow_hint("probe_target", {"matched": False, "app_constraint_count": 0}, symbolic=True)
        self.assertIn("symbolize_at_address", h_probe_zero or "")
        self.assertIsNone(_compute_workflow_hint("probe_target", {"matched": False, "app_constraint_count": 0}, symbolic=False))

        h_budget = _compute_workflow_hint(
            "concolic_search",
            {
                "reached": False,
                "stop_reason": "time_budget",
                "best_input_hex": "0011",
                "stats": {"solves": 3, "unsat_solves": 0, "max_constraint_depth": 10},
            },
            constraint_limit=64,
        )
        self.assertIn("use_last_best=true", h_budget or "")

        h_unsat = _compute_workflow_hint(
            "concolic_search",
            {
                "reached": False,
                "stop_reason": "frontier_exhausted",
                "stats": {"solves": 8, "unsat_solves": 7, "max_constraint_depth": 4},
            },
            constraint_limit=64,
        )
        self.assertIn("High UNSAT rate (7/8)", h_unsat or "")

    def test_non_stdin_skips_spurious_default_write_stdin(self) -> None:
        class _RecordingSession:
            def __init__(self) -> None:
                self.write_stdin_calls: list[tuple[bytes, bool]] = []
                self.close_stdin_calls = 0
                self.mem: dict[int, bytes] = {0x7000: b"AAAA"}

            def start(self, target: str, args=None, cwd=None) -> dict:
                return {"ok": True}

            def close(self) -> dict:
                return {"ok": True}

            def write_stdin(self, data: bytes, *, symbolic: bool = False) -> dict:
                self.write_stdin_calls.append((data, symbolic))
                return {"ok": True}

            def close_stdin(self) -> dict:
                self.close_stdin_calls += 1
                return {"ok": True}

            def break_at_addresses(self, addresses: list[str], *, timeout: float = 15.0) -> dict:
                return {
                    "ok": True,
                    "result": {"matched": True, "matched_address": addresses[0]},
                    "state": {"status": "paused", "pc": addresses[0]},
                }

            def get_registers(self) -> dict:
                return {"ok": True, "result": {"registers": {"rdi": "0x7000"}}}

            def read_memory(self, address: str, size: int) -> dict:
                base = int(address, 16)
                return {"ok": True, "result": {"bytes_hex": self.mem[base][:size].hex()}}

            def write_memory(self, address: str, data: bytes) -> dict:
                self.mem[int(address, 16)] = data
                return {"ok": True}

            def symbolize_memory(self, address: str, size: int) -> dict:
                return {"ok": True, "result": {"base_offset": 0}}

            def recent_path_constraints(self, *, limit: int = 24) -> dict:
                return {"ok": True, "result": {"constraints": []}}

        # 1) probe_target with args and no explicit stdin seed skips write_stdin.
        s1 = _RecordingSession()
        p1 = call_tool(
            "probe_target",
            {"target": "/bin/cli", "args": ["AAAA"], "addresses": ["0x401100"]},
            s1,
        )
        self.assertTrue(p1["matched"])
        self.assertEqual(s1.write_stdin_calls, [])
        self.assertEqual(p1["input_length"], 0)
        self.assertEqual(s1.close_stdin_calls, 1)

        # 2) probe_target with explicit input_length=0 also skips write_stdin.
        s2 = _RecordingSession()
        p2 = call_tool(
            "probe_target",
            {"target": "/bin/cli", "addresses": ["0x401100"], "input_length": 0},
            s2,
        )
        self.assertEqual(s2.write_stdin_calls, [])
        self.assertEqual(p2["input_length"], 0)

        # 3) concolic_search in buffer_mode without explicit stdin seed skips write_stdin.
        s3 = _RecordingSession()
        c3 = call_tool(
            "concolic_search",
            {
                "target": "/bin/cli",
                "args": ["AAAA"],
                "target_addresses": ["0x401200"],
                "symbolize_at_address": "0x401100",
                "symbolize_buffer": "rdi",
                "symbolize_length": 4,
            },
            s3,
        )
        self.assertTrue(c3["reached"])
        self.assertEqual(s3.write_stdin_calls, [])
        self.assertEqual(s3.close_stdin_calls, 1)

        # 4) concolic_search in buffer_mode WITH explicit seed_hex still writes concrete stdin.
        s4 = _RecordingSession()
        c4 = call_tool(
            "concolic_search",
            {
                "target": "/bin/png",
                "target_addresses": ["0x401200"],
                "seed_hex": "89504e47",
                "symbolize_at_address": "0x401100",
                "symbolize_buffer": "rdi",
                "symbolize_length": 4,
            },
            s4,
        )
        self.assertTrue(c4["reached"])
        self.assertEqual(s4.write_stdin_calls, [(b"\x89PNG", False)])

    def test_dynamic_load_bypasses_stale_cache_and_widens_lib_window(self) -> None:
        class _StrcmpStepSession:
            def __init__(self) -> None:
                self.cur = b""
                self.limits_seen: list[int] = []
                self.solves = 0

            def start(self, target: str, args=None, cwd=None) -> dict:
                return {"ok": True}

            def close(self) -> dict:
                return {"ok": True}

            def write_stdin(self, data: bytes, *, symbolic: bool = False) -> dict:
                self.cur = bytes(data)
                return {"ok": True}

            def close_stdin(self) -> dict:
                return {"ok": True}

            def break_at_addresses(self, addresses: list[str], *, timeout: float = 15.0) -> dict:
                hit = self.cur == b"adm"
                return {
                    "ok": True,
                    "result": {"matched": hit, "matched_address": addresses[0] if hit else None},
                    "state": {"status": "paused", "pc": addresses[0] if hit else "0x4013d6"},
                }

            def recent_path_constraints(self, *, limit: int = 24) -> dict:
                self.limits_seen.append(limit)
                # Simulate shared-library noise saturating default limit=64 while app strcmp
                # branch sits past index 64, AND has identical truncated load8(...) preview.
                lib_noise = [
                    {"pc": f"0x7f0000{i:04x}", "label": f"0x{i+1:x}", "taken": True, "expression": f"input(0)=={i}"}
                    for i in range(135)
                ]
                app_branch = {
                    "pc": "0x4013cd",
                    "label": f"0x9{len(self.limits_seen):02x}",
                    "taken": True,
                    "expression": "(!(load8((0x407064 + ...)) == 0x61))",
                }
                all_c = lib_noise + [app_branch]
                return {"ok": True, "result": {"constraints": all_c[:limit]}}

            def solve_path_constraint(self, label: str, negate: bool = True) -> dict:
                self.solves += 1
                target = b"adm"
                for i in range(3):
                    if self.cur[i:i+1] != target[i:i+1]:
                        return {
                            "ok": True,
                            "result": {"status": "sat", "assignments": [{"offset": i, "value": target[i]}]},
                        }
                return {"ok": True, "result": {"status": "unsat", "assignments": []}}

        sess = _StrcmpStepSession()
        res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_strcmp",
                "target_addresses": ["0x401170"],
                "seed_utf8": "usr",
                "max_iterations": 10,
            },
            sess,
        )
        self.assertTrue(res["reached"])
        self.assertEqual(bytes.fromhex(res["input_hex"]), b"adm")
        self.assertIn(256, sess.limits_seen)
        self.assertEqual(sess.solves, 3)

    def test_multipass_state_machine_advances_through_revisited_edges(self) -> None:
        # Simulate a two-pass state machine where Pass 2 revisits the exact same
        # branch PCs/directions (0x401400, 0x401410, 0x401420) on fresh input bytes
        # (offsets 3..5 instead of 0..2), while a Pass-1 side branch offers a dead-end
        # with more unique CFG edges to try to distract the frontier.
        class _MultiPassStateMachineSession:
            def __init__(self) -> None:
                self.cur = b""
                self._constraints: list[dict] = []
                self._solve_map: dict[str, dict] = {}

            def start(self, target: str, args=None, cwd=None) -> dict:
                return {"ok": True, "command": "start", "result": {"target": target}}

            def close(self) -> dict:
                return {"ok": True, "command": "close", "result": {}}

            def write_stdin(self, data: bytes, symbolic: bool = False) -> dict:
                self.cur = bytes(data)
                return {"ok": True, "command": "write_stdin", "result": {"written": len(data)}}

            def close_stdin(self) -> dict:
                return {"ok": True, "command": "close_stdin", "result": {"closed": True}}

            def get_state(self) -> dict:
                return {"ok": True, "command": "get_state", "result": {"status": "paused"}}

            def break_at_addresses(self, addresses: list[str], timeout: float = 5.0) -> dict:
                pcs = ["0x401400", "0x401410", "0x401420"]
                want = [1, 2, 3, 4, 5, 6]
                self._constraints = []
                self._solve_map = {}
                # Distractor side branch on Pass 1 byte 0 == 99 with extra unique edges.
                if len(self.cur) >= 1 and self.cur[0] == 99:
                    for j in range(5):
                        self._constraints.append(
                            {"pc": f"0x4018{j:02x}", "label": f"dead_{j}", "taken": True, "expression": f"(input(6)=={j})"}
                        )
                    self._constraints.reverse()
                    return {"ok": True, "command": "break_at_addresses", "result": {"matched": False, "matched_address": None}}

                for step, expected_val in enumerate(want):
                    pc = pcs[step % 3]
                    ok = len(self.cur) > step and self.cur[step] == expected_val
                    lbl = f"s{step}_{ok}"
                    self._constraints.append(
                        {"pc": pc, "label": lbl, "taken": ok, "expression": f"(input({step}) == {expected_val})"}
                    )
                    if not ok:
                        self._solve_map[lbl] = {
                            "status": "sat",
                            "assignments": [{"offset": step, "value": expected_val}],
                        }
                        self._constraints.reverse()
                        return {"ok": True, "command": "break_at_addresses", "result": {"matched": False, "matched_address": None}}
                    if step == 0:
                        # Offer a Pass-1 distractor flip to test priority over revisited Pass-2 edges.
                        self._solve_map[lbl] = {"status": "sat", "assignments": [{"offset": 0, "value": 99}]}

                self._constraints.reverse()
                return {
                    "ok": True,
                    "command": "break_at_addresses",
                    "result": {"matched": True, "matched_address": addresses[0]},
                    "state": {"status": "paused", "pc": addresses[0]},
                }

            def recent_path_constraints(self, *, limit: int = 24) -> dict:
                return {"ok": True, "command": "recent_path_constraints", "result": {"constraints": self._constraints[:limit]}}

            def solve_path_constraint(self, label: str, negate: bool = True) -> dict:
                res = self._solve_map.get(label, {"status": "unsat", "assignments": []})
                return {"ok": True, "command": "solve_path_constraint", "result": res}

        sess = _MultiPassStateMachineSession()
        res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_multipass_sm",
                "target_addresses": ["0x401999"],
                "input_length": 8,
                "max_iterations": 12,
                "max_solves": 16,
            },
            sess,
        )
        self.assertTrue(res["reached"])
        self.assertEqual(bytes.fromhex(res["input_hex"])[:6], bytes([1, 2, 3, 4, 5, 6]))
        self.assertLessEqual(res["stats"]["iterations"], 10)

    def test_directed_coverage_modes_and_branch_policies(self) -> None:
        # Schema parsimony: target_addresses is optional (directed vs coverage),
        # strategy/cfg_guidance/waypoint_addresses are not exposed, and branch_policy
        # exposes context_sensitive (default) and path_sensitive.
        concolic_spec = next(
            spec for spec in mcp_tools() if spec["name"] == "concolic_search"
        )
        schema = concolic_spec["inputSchema"]
        props = schema["properties"]
        self.assertEqual(schema["required"], ["target"])
        self.assertNotIn("waypoint_addresses", props)
        self.assertNotIn("strategy", props)
        self.assertNotIn("cfg_guidance", props)
        self.assertEqual(
            props["branch_policy"]["enum"], ["context_sensitive", "path_sensitive"]
        )
        self.assertEqual(props["branch_policy"]["default"], "context_sensitive")

        # Shared helper branch PC 0x401400 called from two distinct calling contexts
        # (0x1111 for byte 0 == 0x2a, 0x2222 for byte 1 == 0x77).
        class _ContextHelperSession:
            def __init__(self) -> None:
                self.cur = b""
                self._constraints: list[dict] = []
                self._solve_map: dict[str, dict] = {}
                self.advance_calls = 0

            def start(self, target: str, args=None, cwd=None) -> dict:
                return {"ok": True, "command": "start", "result": {"target": target}}

            def close(self) -> dict:
                return {"ok": True, "command": "close", "result": {}}

            def write_stdin(self, data: bytes, symbolic: bool = False) -> dict:
                self.cur = bytes(data)
                return {"ok": True, "command": "write_stdin", "result": {"written": len(data)}}

            def close_stdin(self) -> dict:
                return {"ok": True, "command": "close_stdin", "result": {"closed": True}}

            def get_state(self) -> dict:
                return {"ok": True, "command": "get_state", "result": {"status": "paused"}}

            def _eval(self) -> bool:
                self._constraints = []
                self._solve_map = {}
                ok0 = len(self.cur) >= 1 and self.cur[0] == 0x2A
                ok1 = len(self.cur) >= 2 and self.cur[1] == 0x77
                self._constraints.append(
                    {
                        "pc": "0x401400",
                        "context": "0x1111",
                        "label": f"c0_{ok0}",
                        "taken": ok0,
                        "expression": "(input(0) == 0x2a)",
                    }
                )
                self._constraints.append(
                    {
                        "pc": "0x401400",
                        "context": "0x2222",
                        "label": f"c1_{ok1}",
                        "taken": ok1,
                        "expression": "(input(1) == 0x77)",
                    }
                )
                self._constraints.reverse()
                self._solve_map[f"c0_{ok0}"] = {
                    "status": "sat",
                    "assignments": [{"offset": 0, "value": 0x00 if ok0 else 0x2A}],
                }
                self._solve_map[f"c1_{ok1}"] = {
                    "status": "sat",
                    "assignments": [{"offset": 1, "value": 0x00 if ok1 else 0x77}],
                }
                return ok0 and ok1

            def advance(self, mode: str, count: int | None = None, timeout: float = 5.0) -> dict:
                self.advance_calls += 1
                self._eval()
                return {
                    "ok": True,
                    "command": "advance",
                    "result": {"mode": mode, "stop_reason": "exited"},
                    "state": {"status": "exited"},
                }

            def break_at_addresses(self, addresses: list[str], timeout: float = 5.0) -> dict:
                hit = self._eval()
                if hit and "0x401999" in addresses:
                    return {
                        "ok": True,
                        "command": "break_at_addresses",
                        "result": {"matched": True, "matched_address": "0x401999"},
                        "state": {"status": "paused", "pc": "0x401999"},
                    }
                return {
                    "ok": True,
                    "command": "break_at_addresses",
                    "result": {"matched": False, "matched_address": None},
                }

            def recent_path_constraints(self, *, limit: int = 24) -> dict:
                return {"ok": True, "command": "recent_path_constraints", "result": {"constraints": self._constraints[:limit]}}

            def solve_path_constraint(self, label: str, negate: bool = True) -> dict:
                return {"ok": True, "command": "solve_path_constraint", "result": self._solve_map.get(label, {"status": "unsat", "assignments": []})}

        # 1. Directed mode (both context_sensitive and path_sensitive)
        for pol in ("context_sensitive", "path_sensitive"):
            sess = _ContextHelperSession()
            res = call_tool(
                "concolic_search",
                {
                    "target": "/bin/mock_ctx",
                    "target_addresses": ["0x401999"],
                    "branch_policy": pol,
                    "input_length": 4,
                    "max_iterations": 10,
                },
                sess,
            )
            self.assertEqual(res["mode"], "directed")
            self.assertEqual(res["branch_policy"], pol)
            self.assertTrue(res["reached"], f"branch_policy={pol} failed: {res}")
            self.assertEqual(bytes.fromhex(res["input_hex"])[:2], bytes([0x2A, 0x77]))
            self.assertEqual(res["stats"]["mode"], "directed")
            self.assertEqual(res["stats"]["branch_policy"], pol)

        # 2. Coverage mode (no target_addresses) covers all 4 (pc, dir, context) triples
        cov_sess = _ContextHelperSession()
        cov_res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_ctx",
                "input_length": 4,
                "max_iterations": 8,
                "max_solves": 12,
            },
            cov_sess,
        )
        self.assertEqual(cov_res["mode"], "coverage")
        self.assertEqual(cov_res["branch_policy"], "context_sensitive")
        self.assertNotIn("reached", cov_res)
        self.assertGreater(cov_sess.advance_calls, 0)
        self.assertEqual(cov_res["stats"]["unique_edges"], 2)
        self.assertEqual(cov_res["stats"]["unique_contexts"], 4)
        self.assertGreaterEqual(len(cov_res["corpus"]), 2)

        # 3. Path-sensitive coverage distinguishes full branch traces (> 4 contexts)
        path_cov_sess = _ContextHelperSession()
        path_cov_res = call_tool(
            "concolic_search",
            {
                "target": "/bin/mock_ctx",
                "branch_policy": "path_sensitive",
                "input_length": 4,
                "max_iterations": 8,
                "max_solves": 12,
            },
            path_cov_sess,
        )
        self.assertEqual(path_cov_res["mode"], "coverage")
        self.assertEqual(path_cov_res["branch_policy"], "path_sensitive")
        self.assertGreater(
            path_cov_res["stats"]["unique_branch_units"],
            path_cov_res["stats"]["unique_contexts"],
        )

        # 4. Invalid branch_policy fails fast
        with self.assertRaises(ValueError):
            call_tool(
                "concolic_search",
                {"target": "/bin/mock_ctx", "branch_policy": "invalid_policy"},
                _ContextHelperSession(),
            )


if __name__ == "__main__":
    unittest.main()

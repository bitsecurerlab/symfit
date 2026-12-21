from __future__ import annotations

from pathlib import Path
import tempfile

from dynamiq.cfg import (
    PersistentBinaryCFG,
    PersistentBranchHistory,
    _DIST_CACHE,
    _MEM_CFG_CACHE,
    hash_path_branch,
)


def test_persistent_cfg_switch_table_icall_merge_and_disk_reload() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        fake_bin = tmp / "sample.bin"
        fake_bin.write_bytes(b"\x7fELFfake-binary-bytes")
        cache_path = tmp / "cfg_cache" / "abc123.json"

        # Function 0x401000 (main) has an unresolved indirect call at 0x401008.
        # Function 0x401200 (handler) has a switch jump table at 0x401204 -> 0x401220 -> call 0x401300 (goal).
        cfg = PersistentBinaryCFG(
            binary_path=str(fake_bin),
            binary_sha256="abc123",
            cache_path=cache_path,
            rizin_bin=None,
            code_min=0x401000,
            code_max=0x401400,
            functions={
                0x401000: {"offset": 0x401000, "size": 0x20, "name": "main", "callrefs": [], "codexrefs": []},
                0x401200: {
                    "offset": 0x401200,
                    "size": 0x40,
                    "name": "handler",
                    "callrefs": [{"from": 0x401224, "to": 0x401300, "type": "CALL"}],
                    "codexrefs": [],
                },
                0x401300: {"offset": 0x401300, "size": 0x10, "name": "goal", "callrefs": [], "codexrefs": []},
            },
            blocks={
                0x401000: [
                    {"addr": 0x401000, "size": 0x8, "opaddr": 0x401004, "jump": 0x401008, "fail": 0x401014},
                    {"addr": 0x401008, "size": 0xC, "opaddr": 0x401010},
                    {"addr": 0x401014, "size": 0xC, "opaddr": 0x40101C},
                ],
                0x401200: [
                    {"addr": 0x401200, "size": 0x10, "opaddr": 0x401208, "cases": [0x401210, 0x401220]},
                    {"addr": 0x401210, "size": 0x10, "opaddr": 0x40121C},
                    {"addr": 0x401220, "size": 0x10, "opaddr": 0x401224},
                ],
                0x401300: [{"addr": 0x401300, "size": 0x10, "opaddr": 0x401308}],
            },
        )
        cfg.save()

        # Before dynamic icall: handler reaches goal via switch table, main does not yet reach goal.
        _, dist_before, _, _ = cfg.compute_distance_map({0x401300})
        assert dist_before == {0x401300: 0, 0x401200: 1}

        # Merge runtime SymFit icall edge 0x401008 -> 0x401200 and verify persistence on disk.
        added = cfg.merge_indirect_edges(
            [
                {"from": "0x401008", "to": "0x401200", "kind": "icall"},
                {"from": "0x401008", "to": "0x401200", "kind": "icall"},  # duplicate ignored
                {"from": "0x7ffff0001000", "to": "0x7ffff0002000", "kind": "icall"},  # lib->lib ignored
            ]
        )
        assert added == 1
        _, dist_after, max_after, edge_after = cfg.compute_distance_map({0x401300})
        assert dist_after == {0x401300: 0, 0x401200: 1, 0x401000: 2}
        assert max_after == 2
        assert (0x401004, True) in edge_after
        assert edge_after[(0x401004, True)] == 1000

        # Reload from disk under fresh caches and verify the dynamic icall persisted!
        _MEM_CFG_CACHE.clear()
        _DIST_CACHE.clear()
        reloaded = PersistentBinaryCFG.load_or_build(
            str(fake_bin),
            cache_dir=tmp / "cfg_cache",
        )
        # Note: load_or_build keys by real file SHA-256; verify direct save->load roundtrip too.
        reloaded_direct = PersistentBinaryCFG(
            binary_path=str(fake_bin),
            binary_sha256="abc123",
            cache_path=cache_path,
            rizin_bin=None,
        )
        assert cache_path.is_file()
        assert reloaded is None or isinstance(reloaded, PersistentBinaryCFG)
        assert reloaded_direct is not None

        # Round-trip using real file SHA-256 via cache_dir.
        real_sha = cfg.binary_sha256
        from dynamiq.cfg import _sha256_file
        actual_sha = _sha256_file(str(fake_bin))
        cfg.binary_sha256 = actual_sha
        cfg.cache_path = tmp / "cfg_cache" / f"{actual_sha}.json"
        cfg.save()
        _MEM_CFG_CACHE.clear()
        _DIST_CACHE.clear()
        loaded = PersistentBinaryCFG.load_or_build(str(fake_bin), cache_dir=tmp / "cfg_cache")
        assert loaded is not None
        assert (0x401008, 0x401200, "icall") in loaded.indirect_edges
        _, dist_reloaded, _, edge_reloaded = loaded.compute_distance_map({0x401300})
        assert dist_reloaded == dist_after
        assert edge_reloaded == edge_after
        del real_sha


def test_persistent_branch_history_roundtrip_and_cross_run_coverage() -> None:
    import os
    from dynamiq.workflows import call_workflow_tool

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        cache_dir = tmp / "cfg_cache"
        fake_bin = tmp / "branch_sample.bin"
        fake_bin.write_bytes(b"\x7fELFbranch-history-test")

        # 1. Direct round-trip of edges, (pc, dir, ctx) tuples, path hashes, flip counts, and corpus.
        h1 = PersistentBranchHistory.load_or_create(str(fake_bin), cache_dir=cache_dir)
        assert h1 is not None
        assert h1.cache_path.parent == cache_dir
        assert h1.cache_path.name.endswith(".branches.json")

        ph_a = hash_path_branch((("0x401000", True),), "0x401010", False)
        ph_b = hash_path_branch((("0x401000", False),), "0x401010", False)
        assert ph_a != ph_b
        assert ph_a == hash_path_branch((("0x401000", True),), "0x401010", False)

        changed = h1.merge_and_save(
            edges={("0x401010", False)},
            ctx_edges={("0x401010", False, "0x1111")},
            path_hashes={ph_a},
            ctx_flips={("0x401010", True, "0x1111"): 2},
            path_flips={ph_b: 1},
            new_corpus_hex=["41424344"],
        )
        assert changed is True
        assert h1.cache_path.is_file()

        h2 = PersistentBranchHistory.load_or_create(str(fake_bin), cache_dir=cache_dir)
        assert h2 is not None
        assert ("0x401010", False) in h2.seen_edges
        assert ("0x401010", False, "0x1111") in h2.seen_ctx_edges
        assert ph_a in h2.seen_path_hashes
        assert h2.ctx_flip_counts[("0x401010", True, "0x1111")] == 2
        assert h2.path_flip_counts[ph_b] == 1
        assert h2.corpus_hex == ["41424344"]

        # No-op merge should not rewrite.
        assert h2.merge_and_save(edges={("0x401010", False)}) is False

        # 2. Cross-run persistence via concolic_search (coverage mode across 2 calls).
        class _MiniCovSession:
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

            def advance(self, mode: str, count=None, timeout: float = 5.0) -> dict:
                ok0 = len(self.cur) >= 1 and self.cur[0] == 0x2A
                ok1 = len(self.cur) >= 2 and self.cur[1] == 0x77
                self._constraints = [
                    {"pc": "0x401400", "context": "0x2222", "label": f"c1_{ok1}", "taken": ok1, "expression": "(input(1)==0x77)"},
                    {"pc": "0x401400", "context": "0x1111", "label": f"c0_{ok0}", "taken": ok0, "expression": "(input(0)==0x2a)"},
                ]
                self._solve_map = {
                    f"c0_{ok0}": {"status": "sat", "assignments": [{"offset": 0, "value": 0x00 if ok0 else 0x2A}]},
                    f"c1_{ok1}": {"status": "sat", "assignments": [{"offset": 1, "value": 0x00 if ok1 else 0x77}]},
                }
                return {"ok": True, "command": "advance", "result": {"mode": mode, "stop_reason": "exited"}}

            def recent_path_constraints(self, *, limit: int = 24) -> dict:
                return {"ok": True, "command": "recent_path_constraints", "result": {"constraints": self._constraints[:limit]}}

            def solve_path_constraint(self, label: str, negate: bool = True) -> dict:
                return {"ok": True, "command": "solve_path_constraint", "result": self._solve_map.get(label, {"status": "unsat", "assignments": []})}

        fake_bin2 = tmp / "cov_persist.bin"
        fake_bin2.write_bytes(b"\x7fELFcov-persist-2")
        prev_env = os.environ.get("DYNAMIQ_CFG_CACHE_DIR")
        os.environ["DYNAMIQ_CFG_CACHE_DIR"] = str(cache_dir)
        try:
            # Run 1: limited to 1 iteration -> covers initial 2 contexts, queues flips, persists to disk.
            res1 = call_workflow_tool(
                "concolic_search",
                {"target": str(fake_bin2), "input_length": 4, "max_iterations": 1, "max_solves": 2},
                _MiniCovSession(),
            )
            assert res1["mode"] == "coverage"
            assert res1["stats"]["persisted_contexts"] == 2

            # Run 2: picks up persisted history & expands to all 4 contexts across runs!
            res2 = call_workflow_tool(
                "concolic_search",
                {"target": str(fake_bin2), "input_length": 4, "max_iterations": 4, "max_solves": 6},
                _MiniCovSession(),
            )
            assert res2["mode"] == "coverage"
            assert res2["stats"]["persisted_contexts"] == 4
        finally:
            if prev_env is None:
                os.environ.pop("DYNAMIQ_CFG_CACHE_DIR", None)
            else:
                os.environ["DYNAMIQ_CFG_CACHE_DIR"] = prev_env


def test_cfg_and_branch_history_work_without_home_env(monkeypatch) -> None:
    from dynamiq.cfg import _resolve_cache_dir, find_rizin_binary

    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.delenv("DYNAMIQ_CFG_CACHE_DIR", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: (_ for _ in ()).throw(RuntimeError("Could not determine home directory."))))
    cache_dir = _resolve_cache_dir()
    assert cache_dir.is_dir()
    _ = find_rizin_binary()

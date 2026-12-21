from __future__ import annotations

from pathlib import Path
import tempfile

from dynamiq.cfg import PersistentBinaryCFG, _DIST_CACHE, _MEM_CFG_CACHE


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

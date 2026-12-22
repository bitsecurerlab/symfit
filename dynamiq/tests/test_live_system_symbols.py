"""Live system-mode tests for automatic kernel/module symbol resolution,
module+offset and symbol breakpoints, maps, and ring-0 backtraces.

Run with RUN_LIVE_QEMU=1 against a built kernel benchmark task (default: hard_0001).
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from dynamiq.script_api import ScriptSession

REPO = Path(__file__).resolve().parents[2]
TASKS = Path(os.environ.get("KBENCH_TASKS_DIR", REPO / "external" / "kernel-bench" / "tasks"))
TASK_ID = os.environ.get("KBENCH_TASK_ID", "hard_0001")
QEMU = Path(
    os.environ.get(
        "IA_LIVE_QEMU_SYSTEM_X86_64_PATH",
        REPO / "build" / "symfit" / "x86_64-softmmu" / "symfit-system-x86_64",
    )
)
PROMPT = "/ # "


def _require_live() -> tuple[dict, dict, Path]:
    if os.environ.get("RUN_LIVE_QEMU") != "1":
        pytest.skip("set RUN_LIVE_QEMU=1 to run live qemu-system integration tests")
    public = TASKS / "public" / TASK_ID
    private = TASKS / "private" / TASK_ID
    if not QEMU.exists() or not (public / "task.json").exists() or not (private / "manifest.json").exists():
        pytest.skip("kernel benchmark task or qemu-system binary not built")
    return json.loads((public / "task.json").read_text()), json.loads((private / "manifest.json").read_text()), public


def _qemu_args(task: dict, public: Path) -> list[str]:
    vm = task["vm"]
    return [
        "-kernel",
        str((public / vm["kernel"]).resolve()),
        "-initrd",
        str(public / vm["initrd"]),
        "-append",
        vm["append"],
        *vm["qemu_args"],
        "-S",
    ]


@pytest.mark.live_qemu
def test_live_system_module_offset_bp_syms_maps_and_backtrace() -> None:
    task, manifest, public = _require_live()
    sysmap = REPO / "external" / "kernel-bench" / "out" / "System.map"
    s = ScriptSession.system(
        qemu_system_path=str(QEMU),
        qemu_args=_qemu_args(task, public),
        arch="x86_64",
        system_map=str(sysmap) if sysmap.is_file() else None,
        modules={"target": str(public / "target.ko")},
    )
    try:
        s.start()
        boot = s.session.advance("continue", timeout=60.0, wait_for=PROMPT)["result"]
        assert boot["matched"], boot

        # 1. bp_add(module, offset) works without any manual serial commands!
        bp = s.bp_add(module=task["goal"]["module"], offset=task["goal"]["offset"])["result"]
        assert bp["armed"] is True
        assert bp["resolved"]["module"] == "target"
        goal_pc = int(bp["address"], 16)

        # 2. syms(module_filter="target") returns live relocated symbols
        syms = s.symbols(module_filter="target")["result"]
        assert syms["elf_type"] == "KERNEL"
        sym_names = {item["name"] for item in syms["symbols"]}
        assert "target_main" in sym_names
        assert "tc_mark_reached" in sym_names

        # 3. maps() lists loaded kernel modules with section addresses
        maps = s.list_memory_maps()["result"]["maps"]["regions"]
        target_region = next(r for r in maps if r["name"] == "target")
        assert ".text" in target_region["sections"]
        assert ".bss" in target_region["sections"]

        # 4. Feed witness -> hits goal breakpoint -> bt() unwinds and symbolizes passively
        cursor = s.session._stream_cursor("stdout")
        s.write_stdin(f"feed {manifest['trusted_witness_hex']}\n")
        hit = s.session.advance("continue", timeout=30.0, wait_for="status=", stdout_cursor=cursor)["result"]
        assert hit["stop_reason"] == "breakpoint", hit
        assert int(hit["pc"], 16) == goal_pc

        bt = s.backtrace(max_frames=10)["result"]
        assert bt["pointer_size"] == 8
        frames = bt["frames"]
        assert len(frames) >= 2
        assert int(frames[0]["pc"], 16) == goal_pc
        frame_syms = [f.get("symbol") or "" for f in frames]
        assert any("[target]" in sym for sym in frame_syms), frames
        if sysmap.is_file():
            assert any("write" in sym for sym in frame_syms), frames
    finally:
        s.close()


@pytest.mark.live_qemu
def test_live_system_bp_add_by_symbol_from_kallsyms_only() -> None:
    task, manifest, public = _require_live()
    # No host modules or vmlinux provided: resolves purely from live guest /proc/kallsyms.
    s = ScriptSession.system(
        qemu_system_path=str(QEMU),
        qemu_args=_qemu_args(task, public),
        arch="x86_64",
    )
    try:
        s.start()
        boot = s.session.advance("continue", timeout=60.0, wait_for=PROMPT)["result"]
        assert boot["matched"], boot

        bp = s.bp_add(symbol="target_main")["result"]
        assert bp["armed"] is True
        target_main_pc = int(bp["address"], 16)

        cursor = s.session._stream_cursor("stdout")
        s.write_stdin(f"feed {manifest['trusted_witness_hex']}\n")
        hit = s.session.advance("continue", timeout=30.0, wait_for="status=", stdout_cursor=cursor)["result"]
        assert hit["stop_reason"] == "breakpoint", hit
        assert int(hit["pc"], 16) == target_main_pc
    finally:
        s.close()

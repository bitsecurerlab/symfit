"""Live end-to-end tests for probe_kernel against a built kernel benchmark task.

Run with RUN_LIVE_QEMU=1 (default task: hard_0001 under external/kernel-bench/tasks).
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


def _require_live() -> tuple[dict, dict, Path, Path]:
    if os.environ.get("RUN_LIVE_QEMU") != "1":
        pytest.skip("set RUN_LIVE_QEMU=1 to run live qemu-system integration tests")
    public = TASKS / "public" / TASK_ID
    private = TASKS / "private" / TASK_ID
    if not QEMU.exists() or not (public / "task.json").exists() or not (private / "manifest.json").exists():
        pytest.skip("kernel benchmark task or qemu-system binary not built")
    return (
        json.loads((public / "task.json").read_text()),
        json.loads((private / "manifest.json").read_text()),
        public,
        private,
    )


@pytest.mark.live_qemu
def test_live_probe_kernel_concrete_miss_and_symbolic_hit() -> None:
    task, manifest, public, private = _require_live()
    vm = task["vm"]
    qemu_args = [
        "-kernel",
        str((public / vm["kernel"]).resolve()),
        "-initrd",
        str(public / vm["initrd"]),
        "-append",
        vm["append"],
        *vm["qemu_args"],
        "-S",
    ]
    sysmap = REPO / "external" / "kernel-bench" / "out" / "System.map"
    goal_spec = f"{task['goal']['module']}+{task['goal']['offset']}"
    witness_hex = manifest["trusted_witness_hex"]
    zero_hex = "00" * (len(witness_hex) // 2)

    s = ScriptSession.system(
        qemu_system_path=str(QEMU),
        qemu_args=qemu_args,
        arch="x86_64",
        system_map=str(sysmap) if sysmap.is_file() else None,
        modules={"target": str(private / "target.ko")},
    )
    try:
        s.start()
        boot = s.session.advance("continue", timeout=60.0, wait_for=PROMPT)["result"]
        assert boot["matched"], boot

        # 1. Zero indirect-edge overhead during concrete boot
        assert s.session.get_indirect_edges()["result"]["count"] == 0

        # 2. Negative control (all-zero input): completes without hitting goal
        miss = s.probe_kernel(
            trigger_command="feed {input_hex}",
            input_hex=zero_hex,
            target_addresses=[goal_spec],
            completion_marker=PROMPT,
            timeout=20.0,
        )
        assert miss["matched"] is False, miss
        assert miss["stop_reason"] == "completed", miss
        assert "status=aborted" in miss["stdout"], miss

        # 3. Full symbolic probe in ONE call: entry bp -> symbolize 400B buffer -> hit goal + constraints + bt
        hit = s.probe_kernel(
            trigger_command="feed {input_hex}",
            input_hex=witness_hex,
            target_addresses=[goal_spec],
            symbolize_at="target:target_main",
            symbolize_buffer="[target:tc_buf]",
            symbolize_length="[target:tc_len]",
            completion_marker=PROMPT,
            include_registers=True,
            include_backtrace=True,
            timeout=30.0,
        )
        assert hit["matched"] is True, hit
        assert hit["stop_reason"] == "target", hit
        assert hit["symbolized"]["size"] == len(witness_hex) // 2
        assert hit["constraint_count"] > 0, hit
        assert any(isinstance(c, dict) and c.get("context") not in (None, "", "0x0") for c in hit["constraints"])
        assert int(hit["registers"]["cpl"], 16) == 0
        frame_syms = [f.get("symbol") or "" for f in hit["backtrace"]]
        assert any("[target]" in sym for sym in frame_syms), hit["backtrace"]
    finally:
        s.close()


@pytest.mark.live_qemu
def test_live_kernel_concolic_search_solves_from_zero_seed() -> None:
    """Solve a real Test-Comp task (case_0042, byte_add-1) inside the live Linux 6.6 kernel from all zeros."""
    if os.environ.get("RUN_LIVE_QEMU") != "1":
        pytest.skip("set RUN_LIVE_QEMU=1 to run live qemu-system integration tests")
    task_id = "case_0042"
    public = TASKS / "public" / task_id
    private = TASKS / "private" / task_id
    if not QEMU.exists() or not (public / "task.json").exists() or not (private / "target.ko").exists():
        pytest.skip("case_0042 kernel benchmark task not built")
    task = json.loads((public / "task.json").read_text())
    vm = task["vm"]
    qemu_args = [
        "-kernel",
        str((public / vm["kernel"]).resolve()),
        "-initrd",
        str(public / vm["initrd"]),
        "-append",
        vm["append"],
        *vm["qemu_args"],
        "-S",
    ]
    goal_spec = f"{task['goal']['module']}+{task['goal']['offset']}"

    s = ScriptSession.system(
        qemu_system_path=str(QEMU),
        qemu_args=qemu_args,
        arch="x86_64",
        modules={"target": str(private / "target.ko")},
    )
    try:
        s.start()
        boot = s.session.advance("continue", timeout=60.0, wait_for=PROMPT)["result"]
        assert boot["matched"], boot

        res = s.kernel_concolic_search(
            trigger_command="feed {input_hex}",
            target_addresses=[goal_spec],
            symbolize_at="target:target_main",
            symbolize_buffer="[target:tc_buf]",
            symbolize_length="[target:tc_len]",
            input_length=8,
            max_iterations=24,
            max_solves=64,
            time_budget_s=60.0,
        )
        assert res["reached"] is True, res
        assert len(bytes.fromhex(res["input_hex"])) == 8
    finally:
        s.close()

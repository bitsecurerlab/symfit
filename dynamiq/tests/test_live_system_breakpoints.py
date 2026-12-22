"""Live system-mode tests for persistent breakpoints and large symbolization.

Uses a kernel-module reachability task built by
aci-evolution/benchmark/kernel/build_tasks.py (default: hard_0001 under
external/kernel-bench/tasks). Run with RUN_LIVE_QEMU=1.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

import pytest

from dynamiq.script_api import ScriptSession

REPO = Path(__file__).resolve().parents[2]
TASKS = Path(os.environ.get("KBENCH_TASKS_DIR", REPO / "external" / "kernel-bench" / "tasks"))
TASK_ID = os.environ.get("KBENCH_TASK_ID", "hard_0001")
QEMU = Path(os.environ.get("IA_LIVE_QEMU_SYSTEM_X86_64_PATH",
                           REPO / "build" / "symfit" / "x86_64-softmmu" / "symfit-system-x86_64"))
PROMPT = "/ # "


def _require_live() -> tuple[dict, dict, Path]:
    if os.environ.get("RUN_LIVE_QEMU") != "1":
        pytest.skip("set RUN_LIVE_QEMU=1 to run live qemu-system integration tests")
    public = TASKS / "public" / TASK_ID
    private = TASKS / "private" / TASK_ID
    if not QEMU.exists() or not (public / "task.json").exists() or not (private / "manifest.json").exists():
        pytest.skip("kernel benchmark task or qemu-system binary not built")
    return json.loads((public / "task.json").read_text()), json.loads((private / "manifest.json").read_text()), public


def _boot(task: dict, public: Path) -> tuple[ScriptSession, int]:
    vm = task["vm"]
    args = ["-kernel", str((public / vm["kernel"]).resolve()), "-initrd", str(public / vm["initrd"]),
            "-append", vm["append"], *vm["qemu_args"], "-S"]
    s = ScriptSession.system(qemu_system_path=str(QEMU), qemu_args=args, arch="x86_64")
    s.start()
    boot = s.session.advance("continue", timeout=60.0, wait_for=PROMPT)["result"]
    assert boot["matched"], boot
    return s, boot["cursor"]


def _goal(s: ScriptSession, task: dict, cursor: int) -> tuple[int, int]:
    s.write_stdin(f"cat /sys/module/target/sections/{task['goal']['section']}\n")
    r = s.session.advance("continue", timeout=10.0, wait_for=PROMPT, stdout_cursor=cursor)["result"]
    base = int(re.findall(r"0x[0-9a-f]{16}", r["stdout"])[0], 16)
    return base + int(task["goal"]["offset"], 16), r["cursor"]


@pytest.mark.live_qemu
def test_persistent_breakpoint_fires_on_plain_continue_and_rearms() -> None:
    task, manifest, public = _require_live()
    s, cursor = _boot(task, public)
    try:
        goal, cursor = _goal(s, task, cursor)
        caps = s.capabilities()["result"]
        assert caps.get("capabilities", caps).get("breakpoints", True)
        added = s.bp_add(hex(goal))["result"]
        assert added["armed"] is True

        for attempt in range(2):  # the same persistent breakpoint fires on every delivery
            s.write_stdin(f"feed {manifest['trusted_witness_hex']}\n")
            r = s.session.advance("continue", timeout=30.0, wait_for="status=", stdout_cursor=cursor)["result"]
            assert r["stop_reason"] == "breakpoint", (attempt, r)
            assert int(r["pc"], 16) == goal
            cursor = r["cursor"]
            regs = s.get_registers(["cpl"])["result"]["registers"]
            assert int(regs["cpl"], 16) == 0
            # Continuing from the breakpoint PC must not re-trap immediately.
            r = s.session.advance("continue", timeout=30.0, wait_for=PROMPT, stdout_cursor=cursor)["result"]
            assert r["matched"], (attempt, r)
            assert "status=reached" in r["stdout"]
            cursor = r["cursor"]
    finally:
        s.close()


@pytest.mark.live_qemu
def test_privilege_condition_filters_breakpoint() -> None:
    task, manifest, public = _require_live()
    s, cursor = _boot(task, public)
    try:
        goal, cursor = _goal(s, task, cursor)
        s.bp_add(hex(goal), privilege=3)  # goal runs in ring 0: must never fire
        s.write_stdin(f"feed {manifest['trusted_witness_hex']}\n")
        r = s.session.advance("continue", timeout=30.0, wait_for="status=reached", stdout_cursor=cursor)["result"]
        assert r["matched"], r
        assert r["stop_reason"] == "stdout_match"
    finally:
        s.close()


@pytest.mark.live_qemu
def test_symbolize_large_kernel_buffer_in_one_call() -> None:
    task, manifest, public = _require_live()
    s, cursor = _boot(task, public)
    try:
        goal, cursor = _goal(s, task, cursor)
        s.bp_add(hex(goal))
        s.write_stdin(f"feed {manifest['trusted_witness_hex']}\n")
        r = s.session.advance("continue", timeout=30.0, wait_for="status=", stdout_cursor=cursor)["result"]
        assert r["stop_reason"] == "breakpoint", r
        # Any mapped kernel buffer works; use the stack page below rsp.
        rsp = int(s.get_registers(["rsp"])["result"]["registers"]["rsp"], 16)
        size = 1024
        t0 = time.time()
        res = s.symbolize_memory(hex((rsp - size) & ~0xF), size, "big")["result"]
        assert res["size"] == size
        assert res.get("bytes_omitted") is True
        assert time.time() - t0 < 5.0
    finally:
        s.close()

#!/usr/bin/env python3
"""Sweep kernel_concolic_search across a split of the kernel benchmark and
independently grade every solved input in a fresh VM.

Usage:
  sweep_concolic.py [--split smoke|evolution|validation|holdout] [--task ID ...]
                    [--tasks-dir DIR] [--time-budget 45]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "dynamiq" / "src"))
sys.path.insert(0, str(HERE))

from build_tasks import replay  # noqa: E402
from dynamiq.script_api import ScriptSession  # noqa: E402


def run_one(tasks_dir: Path, task_id: str, time_budget: float, *, use_snapshot: bool = True) -> dict:
    public = tasks_dir / "public" / task_id
    private = tasks_dir / "private" / task_id
    task = json.loads((public / "task.json").read_text())
    manifest = json.loads((private / "manifest.json").read_text())
    witness_hex = str(manifest.get("trusted_witness_hex") or "")
    input_len = max(1, len(witness_hex) // 2) if witness_hex else 32

    vm = task["vm"]
    bzimage = (public / vm["kernel"]).resolve()
    initrd = public / vm["initrd"]
    tmp_dir = tempfile.TemporaryDirectory(prefix=f"ksweep-{task_id}-")
    qemu_args = [
        "-kernel",
        str(bzimage),
        "-initrd",
        str(initrd),
        "-append",
        vm["append"],
        *vm["qemu_args"],
        "-S",
    ]
    if use_snapshot:
        snap_img = Path(tmp_dir.name) / "snap.qcow2"
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(snap_img), "1M"], check=True)
        qemu_args.extend(["-drive", f"file={snap_img},format=qcow2,if=ide"])
    goal_spec = f"{task['goal']['module']}+{task['goal']['offset']}"
    t0 = time.monotonic()

    s = ScriptSession.system(
        qemu_system_path=str(REPO / "build" / "symfit" / "x86_64-softmmu" / "symfit-system-x86_64"),
        qemu_args=qemu_args,
        arch="x86_64",
        modules={"target": str(private / "target.ko")},
    )
    try:
        s.start()
        boot = s.session.advance("continue", timeout=60.0, wait_for="/ # ")["result"]
        if not boot.get("matched"):
            return {"task_id": task_id, "reached": False, "graded": False, "error": "boot_failed"}

        snap_id: str | None = None
        if use_snapshot:
            s.take_snapshot("booted")
            snap_id = "booted"

        res = s.kernel_concolic_search(
            trigger_command="feed {input_hex}",
            target_addresses=[goal_spec],
            symbolize_at="target:target_main",
            symbolize_buffer="[target:tc_buf]",
            symbolize_length="[target:tc_len]",
            input_length=input_len,
            snapshot_id=snap_id,
            max_iterations=80,
            max_solves=200,
            max_flips_per_run=2,
            constraint_limit=256,
            step_timeout=15.0,
            time_budget_s=time_budget,
        )
    except Exception as exc:  # noqa: BLE001
        return {
            "task_id": task_id,
            "reached": False,
            "graded": False,
            "error": str(exc)[:300],
            "wall_s": round(time.monotonic() - t0, 2),
        }
    finally:
        try:
            s.close()
        except Exception:
            pass
        tmp_dir.cleanup()

    graded = False
    if res.get("reached") and res.get("input_hex"):
        rep = replay(bzimage, initrd, bytes.fromhex(res["input_hex"]))
        graded = bool(rep.get("reached"))

    return {
        "task_id": task_id,
        "private_id": manifest.get("private_id"),
        "input_len": input_len,
        "reached": bool(res.get("reached")),
        "graded": graded,
        "stop_reason": res.get("stop_reason"),
        "stats": res.get("stats"),
        "wall_s": round(time.monotonic() - t0, 2),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--split", action="append", default=[], help="split name(s) from kernel_catalog.json")
    ap.add_argument("--task", action="append", default=[], help="explicit task_id(s)")
    ap.add_argument("--tasks-dir", type=Path, default=REPO / "external" / "kernel-bench" / "tasks")
    ap.add_argument("--time-budget", type=float, default=35.0)
    ap.add_argument("--no-snapshot", action="store_true", help="disable per-iteration VM snapshot restore")
    args = ap.parse_args(argv)

    catalog = json.loads((HERE / "kernel_catalog.json").read_text())
    task_ids: list[str] = []
    for sp in args.split:
        for tid in catalog["splits"][sp]:
            if tid not in task_ids:
                task_ids.append(tid)
    for tid in args.task:
        if tid not in task_ids:
            task_ids.append(tid)
    if not task_ids:
        task_ids = list(catalog["splits"]["smoke"])

    results = []
    for tid in task_ids:
        r = run_one(args.tasks_dir, tid, args.time_budget, use_snapshot=not args.no_snapshot)
        results.append(r)
        st = r.get("stats") or {}
        print(
            f"{tid:10s} len={r.get('input_len', 0):3d} reached={str(r['reached']):5s} "
            f"graded={str(r['graded']):5s} iters={st.get('iterations', 0):2d} "
            f"sat={st.get('sat_solves', 0):3d}/{st.get('solves', 0):3d} "
            f"edges={st.get('unique_edges', 0):3d} wall={r.get('wall_s', 0):5.1f}s "
            f"reason={r.get('stop_reason') or r.get('error')}",
            flush=True,
        )
    passed = sum(1 for r in results if r["graded"])
    print(f"\nSUMMARY: {passed}/{len(results)} solved and independently graded", flush=True)
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())

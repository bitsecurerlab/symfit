#!/usr/bin/env python3
"""Drive one kernel benchmark task end-to-end with the *current* Dynamiq
system-mode interface (no new tools), as a smoke test and a baseline record of
how many manual steps an agent needs today.

Steps: boot -> wait for shell -> resolve module base over the serial console
-> breakpoint at the goal -> deliver the trusted witness -> confirm the goal
breakpoint hits in ring 0. Optionally (--symbolic) break at target_main entry,
symbolize the input buffer, and report the path constraints collected on the
way to the goal.

Usage: dynamiq_smoke.py <tasks-dir> <task_id> [--symbolic]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "dynamiq" / "src"))

from dynamiq.script_api import ScriptSession  # noqa: E402

PROMPT = "/ # "


def result(resp):
    return resp.get("result", resp) if isinstance(resp, dict) else resp


def section_symbol(ko: Path, name: str) -> tuple[str, int]:
    sections = {}
    for line in subprocess.run(["readelf", "-SW", str(ko)], capture_output=True, text=True).stdout.splitlines():
        m = re.match(r"\s*\[\s*(\d+)\]\s+(\S+)", line)
        if m:
            sections[m.group(1)] = m.group(2)
    for line in subprocess.run(["readelf", "-sW", str(ko)], capture_output=True, text=True).stdout.splitlines():
        p = line.split()
        if len(p) >= 8 and p[7] == name and p[6] in sections:
            return sections[p[6]], int(p[1], 16)
    raise KeyError(name)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tasks_dir", type=Path)
    ap.add_argument("task_id")
    ap.add_argument("--symbolic", action="store_true")
    args = ap.parse_args()

    public = args.tasks_dir / "public" / args.task_id
    task = json.loads((public / "task.json").read_text())
    private = next(p for p in (args.tasks_dir / "private").iterdir()
                   if (p / "manifest.json").is_file()
                   and json.loads((p / "manifest.json").read_text())["task_id"] == args.task_id)
    manifest = json.loads((private / "manifest.json").read_text())
    witness = manifest["trusted_witness_hex"]
    vm = task["vm"]
    qemu_args = ["-kernel", str((public / vm["kernel"]).resolve()), "-initrd", str(public / vm["initrd"]),
                 "-append", vm["append"], *vm["qemu_args"], "-S"]

    log: list[dict] = []
    calls = 0

    def step(name, fn, *a, **kw):
        nonlocal calls
        calls += 1
        t0 = time.time()
        r = fn(*a, **kw)
        log.append({"call": name, "seconds": round(time.time() - t0, 3)})
        return r

    s = ScriptSession.system(qemu_args=qemu_args, arch="x86_64")
    out = {"task_id": args.task_id}
    try:
        step("start_system", s.start)
        boot = result(step("advance(wait_for prompt)", s.session.advance, "continue", timeout=60.0, wait_for=PROMPT))
        out["booted"] = bool(boot.get("matched"))
        cursor = boot.get("cursor", 0)

        sec = task["goal"]["section"]
        step("send_line(cat sections)", s.write_stdin, f"cat /sys/module/target/sections/{sec} /sys/module/target/sections/.bss\n")
        r = result(step("advance(wait_for prompt)", s.session.advance, "continue", timeout=10.0, wait_for=PROMPT,
                        stdout_cursor=cursor))
        cursor = r.get("cursor", cursor)
        addrs = re.findall(r"0x[0-9a-f]{16}", r.get("stdout", ""))
        text_base, bss_base = int(addrs[0], 16), int(addrs[1], 16)
        goal = text_base + int(task["goal"]["offset"], 16)
        out["goal_pc"] = hex(goal)

        if args.symbolic:
            ko = private / "target.ko"
            tm_sec, tm_off = section_symbol(ko, "target_main")
            buf_sec, buf_off = section_symbol(ko, "tc_buf")
            len_sec, len_off = section_symbol(ko, "tc_len")
            assert tm_sec == sec and buf_sec == ".bss" and len_sec == ".bss", (tm_sec, buf_sec, len_sec)
            entry = text_base + tm_off
            step("bp_add(target_main)", s.bp_add, hex(entry))

        step("bp_add(goal)", s.bp_add, hex(goal))
        step("send_line(feed witness)", s.write_stdin, f"feed {witness}\n")
        hit = result(step("bp_run", s.bp_run, timeout=30.0))
        pc = int(str(s.pc), 16) if s.pc else None

        if args.symbolic and pc == text_base + tm_off:
            regs = result(step("regs", s.get_registers, ["cpl", "cr3"]))
            out["entry_regs"] = regs.get("registers", regs)
            mem = result(step("mem(tc_buf ptr)", s.read_memory, hex(bss_base + buf_off), 8))
            lmem = result(step("mem(tc_len)", s.read_memory, hex(bss_base + len_off), 8))
            buf_ptr = int.from_bytes(bytes.fromhex(mem.get("bytes", mem.get("data", ""))), "little")
            buf_len = int.from_bytes(bytes.fromhex(lmem.get("bytes", lmem.get("data", ""))), "little")
            out["input_buffer"] = {"address": hex(buf_ptr), "length": buf_len}
            # softmmu symbolize_memory caps a call at 256 bytes; chunk it.
            for off in range(0, buf_len, 256):
                step(f"symbolize_mem(input+{off})", s.symbolize_memory, hex(buf_ptr + off),
                     min(256, buf_len - off), f"input_{off}")
            hit = result(step("bp_run", s.bp_run, timeout=60.0))
            pc = int(str(s.pc), 16) if s.pc else None
            pcs = result(step("recent_path_constraints", s.recent_path_constraints, 64))
            out["path_constraints"] = len(pcs.get("constraints", pcs.get("entries", [])) or [])

        out["goal_hit"] = pc == goal
        if out["goal_hit"]:
            regs = result(step("regs", s.get_registers, ["cpl", "rip"]))
            out["goal_regs"] = regs.get("registers", regs)
        out["final_pc"] = hex(pc) if pc else None
    finally:
        try:
            s.close()
        except Exception:
            pass
    out["tool_calls"] = calls
    out["log"] = log
    print(json.dumps(out, indent=2))
    return 0 if out.get("goal_hit") else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Grade a submission for a kernel-module reachability task.

Usage: grade.py <tasks-dir>/public/<task_id> <submission>
  <submission> is a raw input file, or hex text when it ends in .hex.

Boots a fresh VM from the task's kernel + initramfs, delivers the input once
via a single write() to /dev/target, and reports whether the goal was reached.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_tasks import replay  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    public = Path(argv[0])
    sub = Path(argv[1])
    task = json.loads((public / "task.json").read_text())
    data = bytes.fromhex(sub.read_text().strip()) if sub.suffix == ".hex" else sub.read_bytes()
    if len(data) > int(task["input"]["max_bytes"]):
        print(json.dumps({"task_id": task["task_id"], "reached": False, "error": "input too large"}))
        return 1
    res = replay((public / task["vm"]["kernel"]).resolve(), public / task["vm"]["initrd"], data)
    res.pop("console_tail", None)
    print(json.dumps({"task_id": task["task_id"], **res}))
    return 0 if res["reached"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

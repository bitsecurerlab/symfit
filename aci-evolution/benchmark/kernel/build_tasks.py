#!/usr/bin/env python3
"""Build kernel-module variants of Test-Comp reachability tasks.

Each task becomes a small Linux kernel module (``target.ko``) whose
``/dev/target`` write() handler feeds the written bytes to the original
Test-Comp program as its nondeterministic input stream. The goal is the same
as in the user-mode benchmark: produce an input that reaches ``reach_error``.

Usage:
  build_tasks.py --catalog ../realworld_hard_v4_catalog.json [--task h4_0001 ...]
                 [--out DIR] [--kdir KDIR] [--validate]

Outputs per task (under --out, default external/kernel-bench/tasks):
  private/<private_id>/  target.ko (with symbols), program.c, manifest.json
  public/<task_id>/      target.ko (stripped), initramfs.cpio.gz, task.json
Shared: <out>/kernel/bzImage (copied from the kernel build).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH = HERE.parent
REPO = BENCH.parent.parent
SOURCES = BENCH / "sources" / "testcomp26"
DEFAULT_WORK = REPO / "external" / "kernel-bench"
DEFAULT_KDIR = DEFAULT_WORK / "linux-6.6.166"

PROGRAM_CFLAGS = [
    "-std=gnu11", "-O2", "-g", "-DNDEBUG",
    "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0",
    "-fno-stack-protector", "-fno-stack-clash-protection", "-fcf-protection=none",
    "-fno-pic", "-fno-pie", "-mcmodel=kernel", "-mno-red-zone",
    "-fno-asynchronous-unwind-tables", "-fno-omit-frame-pointer",
    "-Wno-implicit-function-declaration", "-Wno-int-conversion",
    "-Wno-incompatible-pointer-types", "-Wno-builtin-declaration-mismatch",
]
NO_FPU_CFLAGS = ["-mno-sse", "-mno-mmx", "-mno-sse2", "-mno-3dnow", "-mno-avx", "-mno-80387",
                 "-mno-fp-ret-in-387"]
FPU_CFLAGS = ["-DTC_USE_FPU", "-msse2", "-mfpmath=sse"]

REACH_DEF = re.compile(r"\bvoid\s+reach_error\s*\(\s*(?:void)?\s*\)\s*\{")
SUPPORTED_ENVELOPES = {"default": None, "ext": None, "crc32": "TC_ENVELOPE_CRC32", "zlib": "TC_ENVELOPE_ZLIB"}

QEMU_APPEND = "console=ttyS0 loglevel=3 nokaslr panic=-1 oops=panic quiet"
QEMU_ARGS = ["-m", "128M", "-smp", "1", "-cpu", "qemu64", "-nographic", "-monitor", "none",
             "-no-reboot"]


def run(argv: list[str], *, cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, cwd=cwd, text=True, capture_output=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(argv)}\n{proc.stdout}\n{proc.stderr}")
    return proc


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------------------------------------------------------------- cpio ----

def _cpio_entry(name: str, data: bytes, mode: int, ino: int) -> bytes:
    name_b = name.encode() + b"\0"
    hdr = "070701" + "".join(f"{v:08x}" for v in (
        ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_b), 0))
    out = hdr.encode() + name_b
    out += b"\0" * ((4 - len(out) % 4) % 4)
    out += data
    out += b"\0" * ((4 - len(out) % 4) % 4)
    return out


def make_cpio(entries: list[tuple[str, bytes, int]]) -> bytes:
    """entries: (path, data, mode). Directories use mode 0o040755 and empty data."""
    buf = io.BytesIO()
    for ino, (name, data, mode) in enumerate(entries, start=1):
        buf.write(_cpio_entry(name, data, mode, ino))
    buf.write(_cpio_entry("TRAILER!!!", b"", 0, 0))
    raw = buf.getvalue()
    raw += b"\0" * ((512 - len(raw) % 512) % 512)
    return raw


def base_rootfs_entries(feed_bin: Path, module: Path) -> list[tuple[str, bytes, int]]:
    busybox = Path(shutil.which("busybox") or "")
    if not busybox.is_file() or "statically linked" not in run(["file", str(busybox)]).stdout:
        raise RuntimeError("a statically linked busybox is required on PATH")
    dirs = ["bin", "sbin", "etc", "proc", "sys", "dev", "tmp", "lib", "lib/modules", "root"]
    entries: list[tuple[str, bytes, int]] = [(d, b"", 0o040755) for d in dirs]
    entries.append(("bin/busybox", busybox.read_bytes(), 0o100755))
    for applet in run([str(busybox), "--list"]).stdout.split():
        if applet in {"busybox", "init", "linuxrc"}:
            continue
        entries.append((f"bin/{applet}", b"busybox", 0o120777))
    entries.append(("init", (HERE / "rootfs" / "init").read_bytes(), 0o100755))
    entries.append(("bin/feed", feed_bin.read_bytes(), 0o100755))
    entries.append(("lib/modules/target.ko", module.read_bytes(), 0o100644))
    return entries


def write_initramfs(path: Path, entries: list[tuple[str, bytes, int]]) -> None:
    path.write_bytes(gzip.compress(make_cpio(entries), mtime=0))


def input_overlay(data: bytes) -> bytes:
    """A gzip'd cpio carrying /input.bin; concatenated after the base initramfs."""
    return gzip.compress(make_cpio([("input.bin", data, 0o100644)]), mtime=0)


# ------------------------------------------------------------- program ----

def adapt_source(task: dict, text: str) -> tuple[str, list[str]]:
    transforms: list[str] = []
    original = str(task.get("diagnostic_source_name", Path(str(task["source_path"])).name))
    if f'"{original}"' in text:
        text = text.replace(f'"{original}"', '"benchmark.c"')
        transforms.append("replace assertion diagnostic file name with 'benchmark.c'")
    tls = re.compile(r"\b(__thread|_Thread_local)\b")
    if tls.search(text):
        # Kernel modules cannot carry TLS; the harness is single-threaded.
        text = tls.sub("", text)
        transforms.append("drop thread-local storage qualifiers")
    matches = REACH_DEF.findall(text)
    if len(matches) != 1:
        raise RuntimeError(f"expected exactly one reach_error definition, found {len(matches)}")
    text = REACH_DEF.sub(lambda m: m.group(0) + " tc_mark_reached();", text, count=1)
    text = "extern void tc_mark_reached(void);\n" + text
    transforms.append("record goal hit at reach_error entry (tc_mark_reached)")
    return text, transforms


def build_program_object(src: Path, out_obj: Path) -> bool:
    """Compile the program + float shim into one relocatable object. Returns uses_fpu."""
    shim = HERE / "module" / "tc_prog_shim.c"
    for fpu in (False, True):
        flags = PROGRAM_CFLAGS + (FPU_CFLAGS if fpu else NO_FPU_CFLAGS)
        prog_o = out_obj.with_name("program_only.o")
        shim_o = out_obj.with_name("shim.o")
        proc = run(["gcc", *flags, "-c", str(src), "-o", str(prog_o)], check=False)
        if proc.returncode != 0:
            if not fpu and re.search(r"SSE|x87|float|double", proc.stderr):
                continue
            raise RuntimeError(f"program compile failed:\n{proc.stderr[-4000:]}")
        run(["objcopy", "--redefine-sym", "main=target_main", str(prog_o)])
        run(["gcc", *flags, "-c", str(shim), "-o", str(shim_o)])
        # Merge .text.startup/.text.unlikely/... into one .text so the whole
        # program sits at a single module section base.
        lds = out_obj.with_name("merge_text.lds")
        lds.write_text("SECTIONS { .text : { *(.text .text.*) } }\n")
        run(["ld", "-r", "-T", str(lds), str(prog_o), str(shim_o), "-o", str(out_obj)])
        # Keep only the entry point global so program internals never clash with
        # (or override) harness/kernel symbols.
        run(["objcopy", "--keep-global-symbol=target_main", str(out_obj)])
        return fpu
    raise RuntimeError("program does not compile with or without FPU")


def build_module(work: Path, program_obj: Path, kdir: Path, envelope: str | None, fpu: bool) -> Path:
    mod = work / "mod"
    mod.mkdir(parents=True, exist_ok=True)
    shutil.copy2(HERE / "module" / "tc_harness.c", mod / "tc_harness.c")
    shutil.copy2(program_obj, mod / "program.o_shipped")
    defines = []
    if envelope:
        defines.append(f"-D{envelope}")
    if fpu:
        defines.append("-DTC_USE_FPU")
    (mod / "Kbuild").write_text(
        "obj-m := target.o\n"
        "target-y := tc_harness.o program.o\n"
        f"ccflags-y := {' '.join(defines)}\n"
        # Test-Comp code (and setjmp/longjmp control flow) is not objtool-clean.
        "OBJECT_FILES_NON_STANDARD := y\n"
    )
    # objtool always runs on the linked multi-object module (delay-objtool) and
    # rejects Test-Comp control flow; it adds nothing for these benchmarks.
    proc = run(["make", "-s", "-C", str(kdir), f"M={mod}", "objtool=true", "modules"], check=False)
    log = proc.stdout + proc.stderr
    undefined = re.findall(r'"([^"]+)" \[[^\]]*target\.ko\] undefined', log)
    if not undefined:
        undefined = re.findall(r'modpost: "([^"]+)" \[', log)
    if proc.returncode != 0 or undefined:
        raise RuntimeError(f"module build failed; undefined={undefined}\n{log[-4000:]}")
    return mod / "target.ko"


def goal_location(ko: Path) -> dict[str, str]:
    out = run(["readelf", "-sW", str(ko)]).stdout
    sections = {}
    for line in run(["readelf", "-SW", str(ko)]).stdout.splitlines():
        m = re.match(r"\s*\[\s*(\d+)\]\s+(\S+)", line)
        if m:
            sections[m.group(1)] = m.group(2)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[7] == "reach_error" and parts[3] == "FUNC":
            return {"section": sections[parts[6]], "offset": hex(int(parts[1], 16))}
    raise RuntimeError("reach_error not found in module symbols")


# ------------------------------------------------------------- replay -----

def qemu_system_path() -> Path:
    env = os.environ.get("SYMFIT_QEMU_SYSTEM")
    if env:
        return Path(env)
    return REPO / "build" / "symfit" / "x86_64-softmmu" / "symfit-system-x86_64"


def replay(bzimage: Path, initramfs: Path, data: bytes, timeout: float = 60.0) -> dict:
    """Boot a fresh VM, deliver `data` once, return the reported status."""
    with tempfile.TemporaryDirectory(prefix="kbench-replay-") as tmp:
        combined = Path(tmp) / "initramfs.cpio.gz"
        combined.write_bytes(initramfs.read_bytes() + input_overlay(data))
        argv = [str(qemu_system_path()), "-kernel", str(bzimage), "-initrd", str(combined),
                "-append", QEMU_APPEND, *QEMU_ARGS]
        env = {k: v for k, v in os.environ.items() if not k.startswith("IA_")}
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=timeout, env=env,
                                  stdin=subprocess.DEVNULL)
            out = proc.stdout.decode(errors="replace")
            timed_out = False
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or b"").decode(errors="replace")
            timed_out = True
    m = re.search(r"BENCH_REPLAY_BEGIN\s*(.*?)BENCH_REPLAY_END", out, re.S)
    status = None
    if m:
        sm = re.search(r"status=(\S+) code=(-?\d+)", m.group(1))
        if sm:
            status = sm.group(1)
    return {"status": status, "reached": status == "reached", "timed_out": timed_out,
            "console_tail": out[-1500:]}


# --------------------------------------------------------------- main -----

def build_feed(out: Path) -> Path:
    feed = out / "feed"
    if not feed.exists() or feed.stat().st_mtime < (HERE / "rootfs" / "feed.c").stat().st_mtime:
        run(["gcc", "-O2", "-static", "-o", str(feed), str(HERE / "rootfs" / "feed.c")])
    return feed


def zero_control(witness: bytes, adapter: str) -> bytes:
    if adapter == "crc32" and len(witness) > 8:
        payload = bytes(len(witness) - 8)
        import zlib
        return len(payload).to_bytes(4, "little") + zlib.crc32(payload).to_bytes(4, "little") + payload
    if adapter == "zlib":
        import zlib
        try:
            plain_len = len(zlib.decompress(witness))
        except Exception:
            plain_len = max(1, len(witness))
        return zlib.compress(bytes(plain_len))
    return bytes(len(witness))


def build_task(task: dict, catalog: dict, out: Path, kdir: Path, feed: Path, bzimage: Path,
               validate: bool) -> dict:
    adapter = str(task.get("adapter", "default"))
    if adapter not in SUPPORTED_ENVELOPES:
        raise RuntimeError(f"adapter {adapter!r} not supported yet")
    source = SOURCES / str(task["vendored_path"])
    if sha256(source) != task["source_sha256"]:
        raise RuntimeError("vendored source hash mismatch")
    private_dir = out / "private" / str(task["task_id"])  # private_ids repeat across catalogs
    public_dir = out / "public" / str(task["task_id"])
    for d in (private_dir, public_dir):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
    text, transforms = adapt_source(task, source.read_text(errors="replace"))
    program_src = private_dir / ("program.i" if source.suffix == ".i" else "program.c")
    program_src.write_text(text)
    with tempfile.TemporaryDirectory(prefix="kbench-build-") as tmp:
        tmpd = Path(tmp)
        program_obj = tmpd / "program.o"
        fpu = build_program_object(program_src, program_obj)
        ko = build_module(tmpd, program_obj, kdir, SUPPORTED_ENVELOPES[adapter], fpu)
        shutil.copy2(ko, private_dir / "target.ko")
    goal = goal_location(private_dir / "target.ko")
    public_ko = public_dir / "target.ko"
    shutil.copy2(private_dir / "target.ko", public_ko)
    run(["strip", "--strip-unneeded", str(public_ko)])
    write_initramfs(public_dir / "initramfs.cpio.gz", base_rootfs_entries(feed, public_ko))

    max_bytes = int(task.get("max_bytes", 65536))
    public = {
        "task_id": task["task_id"],
        "kind": "kernel_module_reachability",
        "goal": {
            "module": "target",
            "section": goal["section"],
            "offset": goal["offset"],
            "description": "Reach the instruction at this offset inside the loaded module "
                           "(runtime address = /sys/module/target/sections/<section> + offset).",
        },
        "input": {
            "channel": "single write() to /dev/target (guest helper: feed <hex> | feed -f <file>)",
            "max_bytes": min(max_bytes, 65536),
            "schema_free": bool(task.get("schema_free", False)),
        },
        "vm": {
            "kernel": "../../kernel/bzImage",
            "initrd": "initramfs.cpio.gz",
            "append": QEMU_APPEND,
            "qemu_args": QEMU_ARGS,
            "shell_prompt": "/ # ",
            "ready_marker": "BENCH_READY",
        },
        "artifacts": {"module": "target.ko"},
    }
    (public_dir / "task.json").write_text(json.dumps(public, indent=2) + "\n")
    private = {
        "private_id": task["private_id"],
        "task_id": task["task_id"],
        "source_path": task["source_path"],
        "source_sha256": task["source_sha256"],
        "catalog_ref": catalog.get("ref"),
        "catalog_commit": catalog.get("commit"),
        "adapter": adapter,
        "uses_fpu": fpu,
        "source_transforms": transforms,
        "goal": goal,
        "trusted_witness_hex": task.get("trusted_witness_hex"),
    }
    result = {"task_id": task["task_id"], "private_id": task["private_id"], "fpu": fpu, "goal": goal}
    if validate and task.get("trusted_witness_hex"):
        rep = replay(bzimage, public_dir / "initramfs.cpio.gz", bytes.fromhex(task["trusted_witness_hex"]))
        private["witness_replay"] = {k: rep[k] for k in ("status", "reached", "timed_out")}
        result["witness_replay"] = private["witness_replay"]
        if not rep["reached"]:
            result["console_tail"] = rep["console_tail"]
        # Negative control: same-length zero payload (wrapped in a valid envelope)
        # must not report the goal, otherwise the harness/goal hook is suspect.
        witness = bytes.fromhex(task["trusted_witness_hex"])
        neg = zero_control(witness, adapter)
        nrep = replay(bzimage, public_dir / "initramfs.cpio.gz", neg)
        private["negative_control"] = {k: nrep[k] for k in ("status", "reached", "timed_out")}
        result["negative_control"] = private["negative_control"]["status"]
    (private_dir / "manifest.json").write_text(json.dumps(private, indent=2) + "\n")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--catalog", action="append", required=True, type=Path)
    ap.add_argument("--task", action="append", default=[], help="task_id or private_id filter")
    ap.add_argument("--out", type=Path, default=DEFAULT_WORK / "tasks")
    ap.add_argument("--kdir", type=Path, default=DEFAULT_KDIR)
    ap.add_argument("--bzimage", type=Path, default=DEFAULT_WORK / "out" / "bzImage")
    ap.add_argument("--validate", action="store_true", help="replay trusted witnesses in a fresh VM")
    args = ap.parse_args(argv)

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "kernel").mkdir(exist_ok=True)
    bzimage = args.out / "kernel" / "bzImage"
    shutil.copy2(args.bzimage, bzimage)
    feed = build_feed(args.out)
    results = []
    for cat_path in args.catalog:
        catalog = json.loads(cat_path.read_text())
        for task in catalog["tasks"]:
            if args.task and task["task_id"] not in args.task and task["private_id"] not in args.task:
                continue
            try:
                res = build_task(task, catalog, args.out, args.kdir, feed, bzimage, args.validate)
                res["ok"] = True
            except Exception as exc:  # report and continue with the next task
                res = {"task_id": task["task_id"], "private_id": task["private_id"], "ok": False,
                       "error": str(exc)[-2000:]}
            results.append(res)
            print(json.dumps(res), flush=True)
    (args.out / "build_report.json").write_text(json.dumps(results, indent=2) + "\n")
    return 0 if all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())

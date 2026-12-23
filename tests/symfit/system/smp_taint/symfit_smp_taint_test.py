#!/usr/bin/env python3
"""Multi-vCPU concurrent taint test for symfit-system-x86_64.

Boots a tiny multiboot kernel (smp_taint_guest.S) with -smp N. Every vCPU
copies a symbolized, page-straddling buffer, does symbolic arithmetic on a
cross-page load, hands data through a spinlock-protected shared page, and
concretely clears a second symbolized buffer. Afterwards the driver pauses the
VM over IA/RPC and checks:

  * every vCPU ran all iterations (concrete per-CPU counters),
  * every destination byte is symbolic (taint propagated on every vCPU),
  * every concretely cleared byte is concrete again,
  * every shared-page slot is symbolic,
  * the emulator did not crash, hang or report a runtime assertion.

Usage:
  symfit_smp_taint_test.py --build-dir build/symfit [--smp 2 --smp 4]
                           [--accel multi --accel single] [--iters 200]
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[3]
DATA_BASE = 0x00400000
SHARED_BASE = 0x00500000


class TestFailure(RuntimeError):
    pass


def build_guest(tmp: pathlib.Path, ncpu: int, iters: int) -> pathlib.Path:
    obj = tmp / "guest.o"
    elf = tmp / "guest.elf"
    subprocess.run(["as", "--32", "--defsym", f"NCPU={ncpu}", "--defsym",
                    f"ITERS={iters}", "-o", str(obj),
                    str(HERE / "smp_taint_guest.S")], check=True)
    subprocess.run(["ld", "-m", "elf_i386", "--no-warn-rwx-segments", "-T",
                    str(HERE / "smp_taint_guest.ld"), "-o", str(elf), str(obj)],
                   check=True)
    return elf


def wait_for_socket(path: pathlib.Path, proc: subprocess.Popen, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise TestFailure(f"emulator exited early rc={proc.returncode}\n{err[-4000:]}")
        if path.exists():
            return
        time.sleep(0.05)
    raise TestFailure(f"timed out waiting for {path}")


class Rpc:
    def __init__(self, path: pathlib.Path, timeout: float) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(str(path))
        self.buf = b""
        self.next_id = 1

    def call(self, method: str, params: dict | None = None) -> dict:
        req = {"id": self.next_id, "method": method}
        if params is not None:
            req["params"] = params
        self.next_id += 1
        self.sock.sendall(json.dumps(req).encode() + b"\n")
        while b"\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise TestFailure("IA/RPC socket closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        resp = json.loads(line)
        if resp.get("ok") is not True:
            raise TestFailure(f"IA/RPC {method} failed: {resp}")
        return resp["result"]

    def labels(self, addr: int, size: int) -> list[bool]:
        res = self.call("read_symbolic_memory", {"address": hex(addr), "size": size})
        return [bool(b["symbolic"]) for b in res["bytes"]]

    def read_u32(self, addr: int) -> int:
        res = self.call("read_memory", {"address": hex(addr), "size": 4,
                                        "address_space": "physical"})
        return int.from_bytes(bytes.fromhex(res["bytes"]), "little")


def block(cpu: int) -> int:
    return DATA_BASE + cpu * 0x10000


def run_case(binary: pathlib.Path, ncpu: int, accel: str, iters: int,
             timeout: float, keep: bool) -> dict:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=f"symfit-smp{ncpu}-{accel}-"))
    try:
        elf = build_guest(tmp, ncpu, iters)
        serial = tmp / "serial.log"
        rpc_path = tmp / "ia.sock"
        cmd = [str(binary), "-machine", "pc", "-m", "64", "-smp", str(ncpu),
               "-accel", f"tcg,thread={accel}", "-kernel", str(elf),
               "-display", "none", "-monitor", "none", "-parallel", "none",
               "-no-reboot", "-serial", f"file:{serial}"]
        env = dict(os.environ, IA_RPC_SOCKET=str(rpc_path))
        t0 = time.monotonic()
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)
        try:
            wait_for_socket(rpc_path, proc, timeout)
            rpc = Rpc(rpc_path, timeout)
            status = rpc.call("query_status")
            if status.get("status") != "paused":
                raise TestFailure(f"guest did not start paused: {status}")
            # Symbolize each CPU's source and clear buffers (page-straddling).
            for cpu in range(ncpu):
                for off in (0x1000 - 6, 0x5000 - 6):
                    rpc.call("symbolize_memory", {"address": hex(block(cpu) + off),
                                                  "size": 16})
            pre_dst = rpc.labels(block(0) + 0x3000 - 6, 16)
            if any(pre_dst):
                raise TestFailure("destination symbolic before the guest ran")
            rpc.call("resume")
            deadline = time.monotonic() + timeout
            text = ""
            while time.monotonic() < deadline:
                text = serial.read_text(errors="replace") if serial.exists() else ""
                if "SMP_TAINT_DONE" in text and text.endswith("\n"):
                    break
                if proc.poll() is not None:
                    raise TestFailure(f"emulator exited rc={proc.returncode} before marker;"
                                      f" serial={text!r}\n{proc.stderr.read()[-4000:]}")
                time.sleep(0.05)
            else:
                raise TestFailure(f"timed out waiting for guest marker; serial={text!r}")
            run_s = time.monotonic() - t0
            rpc.call("pause")
            aps = int(text.split("aps=")[1].strip()[:1])
            failures = []
            if aps != ncpu - 1:
                failures.append(f"only {aps} of {ncpu - 1} APs checked in")
            per_cpu = []
            for cpu in range(ncpu):
                count = rpc.read_u32(block(cpu) + 0x8000)
                dst = rpc.labels(block(cpu) + 0x3000 - 6, 16)
                clr = rpc.labels(block(cpu) + 0x5000 - 6, 16)
                src = rpc.labels(block(cpu) + 0x1000 - 6, 16)
                shared = rpc.labels(SHARED_BASE + 0x1000 - 2 + 4 * cpu, 4)
                per_cpu.append({"cpu": cpu, "count": count,
                                "src_symbolic": sum(src), "dst_symbolic": sum(dst),
                                "clr_symbolic": sum(clr),
                                "shared_symbolic": sum(shared)})
                if count != iters:
                    failures.append(f"cpu{cpu} ran {count}/{iters} iterations")
                if not all(src):
                    failures.append(f"cpu{cpu} source lost taint: {src}")
                if not all(dst):
                    failures.append(f"cpu{cpu} destination not fully symbolic: {dst}")
                if any(clr):
                    failures.append(f"cpu{cpu} concrete clear left taint: {clr}")
                if not all(shared):
                    failures.append(f"cpu{cpu} shared slot not symbolic: {shared}")
            try:
                rpc.call("close")
            except Exception:
                pass
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            stderr = proc.stderr.read() if proc.stderr else ""
        for bad in ("Assertion", "AddressSanitizer", "Segmentation", "FATAL", "double free",
                    "corrupted"):
            if bad in stderr:
                failures.append(f"emulator stderr contains {bad!r}")
        return {"smp": ncpu, "accel": accel, "iters": iters, "run_seconds": round(run_s, 2),
                "ok": not failures, "failures": failures, "per_cpu": per_cpu,
                "stderr_tail": stderr[-1500:] if failures else ""}
    finally:
        if keep:
            print(f"kept {tmp}", file=sys.stderr)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build-dir", default=str(PROJECT_ROOT / "build" / "symfit"))
    ap.add_argument("--smp", type=int, action="append")
    ap.add_argument("--accel", choices=["multi", "single"], action="append")
    ap.add_argument("--iters", type=int, default=200)
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    binary = pathlib.Path(args.build_dir) / "x86_64-softmmu" / "symfit-system-x86_64"
    if not os.access(binary, os.X_OK):
        print(f"missing {binary}", file=sys.stderr)
        return 2
    results = []
    for _ in range(args.repeat):
        for accel in args.accel or ["multi", "single"]:
            for ncpu in args.smp or [2, 4]:
                try:
                    r = run_case(binary, ncpu, accel, args.iters, args.timeout, args.keep)
                except (TestFailure, subprocess.CalledProcessError) as exc:
                    r = {"smp": ncpu, "accel": accel, "ok": False, "failures": [str(exc)]}
                results.append(r)
                tag = "ok  " if r["ok"] else "FAIL"
                extra = f" {r.get('run_seconds', '?')}s"
                print(f"{tag} smp={ncpu} accel={accel}{extra}"
                      + ("" if r["ok"] else f" :: {r['failures'][:3]}"), flush=True)
    if args.json:
        print(json.dumps(results, indent=2))
    return 0 if all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())

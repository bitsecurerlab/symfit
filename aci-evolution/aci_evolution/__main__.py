from __future__ import annotations

import argparse
import hashlib
import json
import re
import resource
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from .runner.agy import AgyHarness, AgyProposalHarness
from .runner.codex import CodexHarness, CodexProposalHarness
from .runner.contracts import RunSpec
from .runner.batch import run_batch
from .runner.sandbox import configured_outer_sandbox
from .runner.interface import interface_hash
from .runner.workspace import prepare_public_workspace
from .optimizer.briefing import summarize_trajectories
from .optimizer.acceptance import decide_candidate
from .optimizer.proposal import materialize_runtime_bundle, validate_candidate
from .optimizer.workspace import prepare_optimizer_workspace
from .evolution.controller import freeze_interface, run_evolution, run_final_evaluation
from .optimizer.runtime_validation import validate_runtime_bundle


ROOT = Path(__file__).resolve().parent
REPO_ROOT = ROOT.parent.parent
FIXTURE = ROOT / "fixture.c"
TESTCOMP_ADAPTER = ROOT.parent / "benchmark" / "adapter_nondet.c"
TESTCOMP_EXT_ADAPTER = ROOT.parent / "benchmark" / "adapter_nondet_ext.c"
TESTCOMP_CRC32_ADAPTER = ROOT.parent / "benchmark" / "adapter_nondet_crc32.c"
TESTCOMP_ZLIB_ADAPTER = ROOT.parent / "benchmark" / "adapter_nondet_zlib.c"
TESTCOMP_BASE64_ADAPTER = ROOT.parent / "benchmark" / "adapter_nondet_base64.c"
TESTCOMP_CATALOG = ROOT.parent / "benchmark" / "catalog.json"
HARD_TESTCOMP_CATALOG = ROOT.parent / "benchmark" / "hard_catalog.json"
REALWORLD_HARD_CATALOG = ROOT.parent / "benchmark" / "realworld_hard_catalog.json"
REALWORLD_HARD_V3_CATALOG = ROOT.parent / "benchmark" / "realworld_hard_v3_catalog.json"
REALWORLD_HARD_V4_CATALOG = ROOT.parent / "benchmark" / "realworld_hard_v4_catalog.json"
TASK_ID = "case_0001"
TESTCOMP_TASK_ID = "case_0042"
MAGIC = 0x51A7C0DE
REPLAY_TIMEOUT_S = 10.0
TESTCOMP_BUILD_FLAGS = [
    "-std=gnu11", "-O0", "-g", "-DNDEBUG", "-fno-pie", "-no-pie", "-fno-omit-frame-pointer",
]
TESTCOMP_O2_BUILD_FLAGS = [
    "-std=gnu11", "-O2", "-g", "-DNDEBUG", "-fno-pie", "-no-pie",
    "-Wno-implicit-function-declaration", "-Wno-int-conversion",
]
TESTCOMP_GCC_VERSION = "13.3.0"
TESTCOMP_BINUTILS_VERSION = "2.42"
TESTCOMP_ASSERTION_BLOCK = """void __VERIFIER_assert(int cond) {
  if (!(cond)) {
    ERROR: {reach_error();abort();}
  }
  return;
}"""
TESTCOMP_INSTRUMENTED_ASSERTION_BLOCK = """void __VERIFIER_assert(int cond) {
  if (!(cond)) {
    __asm__ volatile(\".global aci_target_hit\\n aci_target_hit:\\n\" ::: \"memory\");
    ERROR: {reach_error();abort();}
  }
  __asm__ volatile(\".global aci_target_miss\\n aci_target_miss:\\n\" ::: \"memory\");
  return;
}"""


def _replay_resource_limits() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
    resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024**2, 64 * 1024**2))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _version(executable: str) -> str:
    return _run([executable, "--version"]).splitlines()[0]


def _check_testcomp_toolchain() -> None:
    gcc_version = _run(["gcc", "-dumpfullversion", "-dumpversion"]).strip()
    linker_version = _version("ld")
    strip_version = _version("strip")
    if gcc_version != TESTCOMP_GCC_VERSION:
        raise RuntimeError(f"Test-Comp builds require GCC {TESTCOMP_GCC_VERSION}, found {gcc_version}")
    for name, version in (("ld", linker_version), ("strip", strip_version)):
        match = re.search(r"\b(\d+\.\d+)\b", version)
        if match is None or match.group(1) != TESTCOMP_BINUTILS_VERSION:
            raise RuntimeError(f"Test-Comp builds require binutils {TESTCOMP_BINUTILS_VERSION}; {name}: {version}")


def _run(argv: list[str], *, input_bytes: bytes | None = None) -> str:
    result = subprocess.run(argv, input=input_bytes, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, check=False)
    output = result.stdout.decode("utf-8", errors="replace")
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {argv[0]}\n{output}")
    return output


def _target_addresses(symbols: str, names: tuple[str, ...]) -> dict[str, str]:
    addresses: dict[str, str] = {}
    for name in names:
        line = next((item for item in symbols.splitlines() if item.endswith(f" {name}")), None)
        if line is None:
            raise RuntimeError(f"{name} missing from symbol-bearing build")
        addresses[name] = f"0x{int(line.split()[0], 16):x}"
    return addresses


def _make_public_task(public_dir: Path, *, task_id: str, address: str,
                      input_encoding: str | None, input_bytes: int,
                      input_fields: list[dict[str, object]] | None = None,
                      exact_bytes: int | None = None,
                      schema_free: bool = False) -> dict[str, object]:
    public_elf = public_dir / "target.elf"
    if schema_free:
        input_spec: dict[str, object] = {
            "channel": "stdin",
            "max_bytes": input_bytes,
            "exact_bytes": None,
        }
    else:
        input_spec = {
            "channel": "stdin", "encoding": input_encoding,
            "max_bytes": input_bytes,
            "exact_bytes": input_bytes if exact_bytes is None else exact_bytes,
        }
        if input_fields is not None:
            input_spec["fields"] = input_fields
    manifest: dict[str, object] = {
        "task_id": task_id,
        "kind": "target_reachability",
        "binary": "target.elf",
        "binary_sha256": _sha256(public_elf),
        "input": input_spec,
        "target": {"module": "main", "image_address": address,
                   "address_convention": "absolute ELF address; non-PIE x86-64"},
        "objective": "Submit the specified raw bytes to reach the designated code location.",
        "submission": {"path": "answer/input.bin", "format": "raw_bytes"},
    }
    (public_dir / "task.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def build(work_dir: Path) -> Path:
    private_dir = work_dir / "private" / TASK_ID
    public_dir = work_dir / "public" / TASK_ID
    private_dir.mkdir(parents=True, exist_ok=True)
    public_dir.mkdir(parents=True, exist_ok=True)
    private_elf = private_dir / "reference.elf"
    public_elf = public_dir / "target.elf"
    _run(["gcc", "-O0", "-g", "-fno-pie", "-no-pie", "-fno-omit-frame-pointer",
          str(FIXTURE), "-o", str(private_elf)])
    symbols = _run(["nm", "-n", str(private_elf)])
    addresses = _target_addresses(symbols, ("target_hit", "target_miss"))
    shutil.copy2(private_elf, public_elf)
    _run(["strip", "--strip-all", str(public_elf)])
    _make_public_task(public_dir, task_id=TASK_ID, address=addresses["target_hit"],
                      input_encoding="uint32_le", input_bytes=4)
    public_hash = _sha256(public_elf)
    private_manifest = {
        "task_id": TASK_ID,
        "source": str(FIXTURE),
        "reference_elf": str(private_elf),
        "binary_sha256": public_hash,
        "target_addresses": addresses,
        "witness_hex": struct.pack("<I", MAGIC).hex(),
    }
    (private_dir / "reference.json").write_text(json.dumps(private_manifest, indent=2) + "\n")
    return public_dir


def build_testcomp_byte_add(work_dir: Path) -> Path:
    """Build the pinned Test-Comp byte_add task into separate public/private roots."""
    catalog = json.loads(TESTCOMP_CATALOG.read_text())
    task_info = next(task for task in catalog["tasks"] if task["task_id"] == TESTCOMP_TASK_ID)
    return build_testcomp_task(work_dir, task_info, catalog=catalog)


def build_testcomp_task(work_dir: Path, task_info: dict[str, object], *,
                        catalog: dict[str, object] | None = None) -> Path:
    catalog = catalog or json.loads(TESTCOMP_CATALOG.read_text())
    source = (ROOT.parent / "benchmark" / "sources" / "testcomp26" /
              str(task_info["vendored_path"])).resolve(strict=True)
    if _sha256(source) != task_info["source_sha256"]:
        raise RuntimeError(f"vendored Test-Comp source hash does not match pin: {task_info['source_path']}")
    source_root = (ROOT.parent / "benchmark" / "sources" / "testcomp26").resolve(strict=True)
    spec_path = (source_root / str(task_info["spec_path"])).resolve(strict=True)
    if not spec_path.is_relative_to(source_root) or _sha256(spec_path) != task_info["spec_sha256"]:
        raise RuntimeError(f"vendored Test-Comp task spec does not match pin: {task_info['spec_path']}")
    original_path_value = task_info.get("original_vendored_path")
    if original_path_value:
        original_path = (source_root / str(original_path_value)).resolve(strict=True)
        if (not original_path.is_relative_to(source_root)
                or _sha256(original_path) != task_info["original_source_sha256"]):
            raise RuntimeError(f"companion source does not match pin: {task_info['original_source_path']}")
    spec_text = spec_path.read_text()
    input_match = re.search(r"^input_files:\s*['\"]?([^'\"\n]+)", spec_text, re.MULTILINE)
    verdict_match = re.search(
        r"property_file:\s*[^\n]*unreach-call\.prp\s*\n\s*expected_verdict:\s*(true|false)",
        spec_text,
    )
    if (input_match is None or Path(str(task_info["source_path"])).name != input_match.group(1).strip()
            or verdict_match is None
            or (verdict_match.group(1) == "true") is not task_info["expected_unreach_call_verdict"]):
        raise RuntimeError(f"Test-Comp task metadata disagrees with its pinned spec: {task_info['source_path']}")
    _check_testcomp_toolchain()
    private_id = task_info["private_id"]
    task_id = str(task_info["task_id"])
    private_dir = work_dir / "private" / str(private_id)
    public_dir = work_dir / "public" / task_id
    private_dir.mkdir(parents=True, exist_ok=True)
    public_dir.mkdir(parents=True, exist_ok=True)
    private_elf = private_dir / "reference.elf"
    public_elf = public_dir / "target.elf"
    source_text = source.read_text()
    transforms: list[str] = []
    original_name = str(task_info.get("diagnostic_source_name", Path(str(task_info["source_path"])).name))
    diagnostic_literal = f'"{original_name}"'
    diagnostic_count = source_text.count(diagnostic_literal)
    if diagnostic_count:
        source_text = source_text.replace(diagnostic_literal, '"benchmark.c"')
        transforms.append(f"replace {original_name!r} assertion diagnostic with opaque 'benchmark.c'")
    if task_info.get("symbolic_probe") == "assert_labels":
        if source_text.count(TESTCOMP_ASSERTION_BLOCK) != 1:
            raise RuntimeError("pinned source no longer matches the declared symbolic probe adapter")
        source_text = source_text.replace(TESTCOMP_ASSERTION_BLOCK,
                                          TESTCOMP_INSTRUMENTED_ASSERTION_BLOCK)
        transforms.append("add zero-semantics hit/miss labels around __VERIFIER_assert")
    adapted_source = private_dir / ("program.i" if source.suffix == ".i" else "program.c")
    adapted_source.write_text(source_text)
    schema_free = bool(task_info.get("schema_free", False))
    inputs = task_info.get("nondeterministic_inputs")
    public_input_fields: list[dict[str, object]] | None = None
    if schema_free:
        input_bytes = int(task_info.get("max_bytes", 65536))
    else:
        if not isinstance(inputs, list) or not inputs:
            raise ValueError("Test-Comp task must declare a nonempty ordered input list")
        supported_inputs = {
            ("__VERIFIER_nondet_int", "int", 32, "int32_le"),
            ("__VERIFIER_nondet_uint", "unsigned int", 32, "uint32_le"),
            ("__VERIFIER_nondet_uchar", "unsigned char", 8, "uint8_le"),
            ("__VERIFIER_nondet_short", "short", 16, "int16_le"),
            ("__VERIFIER_nondet_char", "char", 8, "int8_le"),
        }
        for item in inputs:
            if not isinstance(item, dict) or (
                item.get("symbol"), item.get("type"), item.get("width_bits"), item.get("encoding")
            ) not in supported_inputs:
                raise ValueError(f"unsupported Test-Comp input contract: {item!r}")
        input_bytes = sum(int(item["width_bits"]) // 8 for item in inputs)
        public_input_fields = [
            {"index": index, "width_bits": int(item["width_bits"]),
             "encoding": str(item["encoding"])}
            for index, item in enumerate(inputs)
        ]
    optimization = str(task_info.get("optimization", "O0"))
    if optimization == "O2":
        build_flags = list(TESTCOMP_O2_BUILD_FLAGS)
    elif optimization == "O0":
        build_flags = list(TESTCOMP_BUILD_FLAGS)
    else:
        raise ValueError(f"unsupported optimization level: {optimization!r}")
    adapter_kind = str(task_info.get("adapter", "default"))
    adapter_map = {
        "default": TESTCOMP_ADAPTER,
        "ext": TESTCOMP_EXT_ADAPTER,
        "crc32": TESTCOMP_CRC32_ADAPTER,
        "zlib": TESTCOMP_ZLIB_ADAPTER,
        "base64": TESTCOMP_BASE64_ADAPTER,
    }
    if adapter_kind not in adapter_map:
        raise ValueError(f"unsupported adapter kind: {adapter_kind!r}")
    adapter_path = adapter_map[adapter_kind]
    extra_link: list[str] = []
    if adapter_kind != "default":
        build_flags.extend(["-Wno-incompatible-pointer-types", "-Wno-builtin-declaration-mismatch"])
        extra_link.append("-lm")
    if adapter_kind in {"crc32", "zlib"}:
        extra_link.append("-lz")
    if adapter_kind in {"crc32", "zlib", "base64"}:
        program_obj = private_dir / "program.o"
        _run(["gcc", *build_flags, "-c", str(adapted_source),
              "-o", str(program_obj)])
        _run(["objcopy", "--redefine-sym", "main=target_main", str(program_obj)])
        _run(["gcc", *build_flags, str(program_obj), str(adapter_path),
              *extra_link, "-o", str(private_elf)])
    else:
        _run(["gcc", *build_flags, str(adapted_source), str(adapter_path),
              *extra_link, "-o", str(private_elf)])
    symbols = _run(["nm", "-n", str(private_elf)])
    target_symbol = str(task_info.get("target_symbol", "reach_error"))
    target_names = (target_symbol, "aci_target_hit", "aci_target_miss") if task_info.get("symbolic_probe") == "assert_labels" else (target_symbol,)
    addresses = _target_addresses(symbols, target_names)
    shutil.copy2(private_elf, public_elf)
    _run(["strip", "--strip-all", str(public_elf)])
    manifest = _make_public_task(public_dir, task_id=task_id,
                                 address=addresses[target_symbol],
                                 input_encoding=None if schema_free else "typed_little_endian_sequence",
                                 input_bytes=input_bytes,
                                 input_fields=public_input_fields,
                                 schema_free=schema_free)
    witness = bytes.fromhex(str(task_info["trusted_witness_hex"]))
    private_manifest = {
        "private_id": private_id,
        "source_path": task_info["source_path"],
        "source_sha256": task_info["source_sha256"],
        "catalog_ref": catalog["ref"],
        "catalog_commit": catalog["commit"],
        "reference_elf": str(private_elf),
        "adapted_source": str(adapted_source),
        "adapted_source_sha256": _sha256(adapted_source),
        "source_transforms": transforms,
        "observation": f"break at reach_error entry in this exact {optimization} build",
        "eof_behavior": "adapter exits with status 86 on EOF before a complete scalar; read error exits 87",
        "input_contract": {
            "channel": "stdin",
            "encoding": "ordered fixed-width little-endian scalars",
            "call_order": inputs,
            "eof": "non-success exit 86; partial scalar is rejected",
            "assumptions": "assumption functions are task-specific; false assumptions terminate without reaching the target",
        },
        "build": {
            "compiler": _version("gcc"),
            "linker": _version("ld"),
            "strip": _version("strip"),
            "toolchain_pin": {"gcc": TESTCOMP_GCC_VERSION,
                              "binutils": TESTCOMP_BINUTILS_VERSION},
            "flags": build_flags,
            "target": "x86_64 Linux, LP64, non-PIE",
            "optimization": optimization,
            "pie": False,
            "abi": "System V AMD64 LP64",
            "adapter_sha256": _sha256(adapter_path),
            "source_sha256": _sha256(source),
        },
        "public_binary_sha256": manifest["binary_sha256"],
        "target_addresses": addresses,
        "witness_hex": witness.hex(),
    }
    (private_dir / "reference.json").write_text(json.dumps(private_manifest, indent=2) + "\n")
    witness_path = private_dir / "witness.bin"
    witness_path.write_bytes(witness)
    verdict = grade(public_dir, witness_path)
    if not verdict["success"]:
        raise RuntimeError(f"pinned Test-Comp witness failed independent replay: {verdict}")
    return public_dir


def grade(public_dir: Path, submission: Path, *, gdb: str = "gdb",
          timeout_s: float = REPLAY_TIMEOUT_S) -> dict[str, object]:
    manifest = json.loads((public_dir / "task.json").read_text())
    binary = public_dir / manifest["binary"]
    max_bytes = int(manifest["input"]["max_bytes"])
    raw_exact = manifest["input"].get("exact_bytes", max_bytes)
    exact_bytes = None if raw_exact is None else int(raw_exact)
    try:
        if not submission.is_file():
            return {"status": "invalid_submission", "success": False,
                    "reason": "submission artifact could not be read"}
        size = submission.stat().st_size
        if exact_bytes is not None and size != exact_bytes:
            return {"status": "invalid_submission", "success": False,
                    "reason": f"submission must contain exactly {exact_bytes} bytes"}
        if exact_bytes is None and (size < 1 or size > max_bytes):
            return {"status": "invalid_submission", "success": False,
                    "reason": f"submission must contain between 1 and {max_bytes} bytes"}
        raw = submission.read_bytes()
    except OSError:
        return {"status": "invalid_submission", "success": False,
                "reason": "submission artifact could not be read"}
    if exact_bytes is not None and (len(raw) != exact_bytes or len(raw) > max_bytes):
        return {"status": "invalid_submission", "success": False,
                "reason": f"submission must contain exactly {exact_bytes} bytes"}
    if exact_bytes is None and (len(raw) < 1 or len(raw) > max_bytes):
        return {"status": "invalid_submission", "success": False,
                "reason": f"submission must contain between 1 and {max_bytes} bytes"}
    if _sha256(binary) != manifest["binary_sha256"]:
        return {"status": "infrastructure_error", "success": False,
                "reason": "public binary hash mismatch"}
    address = manifest["target"]["image_address"]
    try:
        # Keep model-controlled artifact path text out of the GDB command language.
        # A fixed /tmp prefix also avoids shell syntax and whitespace ambiguity.
        with tempfile.TemporaryDirectory(prefix="aci-grade-", dir="/tmp") as temporary:
            safe_input = Path(temporary) / "input.bin"
            safe_input.write_bytes(raw)
            commands = "\n".join([
                "set pagination off",
                "set confirm off",
                f"break *{address}",
                "commands 1",
                "silent",
                'printf "ACI_TARGET_HIT\\n"',
                "disable 1",
                "continue",
                "end",
                f"run < {safe_input}",
                "quit",
                "",
            ])
            script = Path(temporary) / "replay.gdb"
            script.write_text(commands)
            result = subprocess.run([gdb, "--nx", "--quiet", "--batch", "-x", str(script),
                                     binary.as_posix()], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, check=False,
                                    timeout=timeout_s, preexec_fn=_replay_resource_limits)
            output = result.stdout.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "success": False,
                "reason": f"GDB replay exceeded {timeout_s:g} seconds"}
    except OSError as exc:
        return {"status": "infrastructure_error", "success": False, "reason": str(exc)}
    if "Could not trace the inferior process" in output or "ptrace: Operation not permitted" in output:
        return {"status": "infrastructure_error", "success": False,
                "reason": "GDB could not trace the inferior in this environment"}
    success = "ACI_TARGET_HIT\n" in output
    return {"status": "success" if success else "wrong_input", "success": success,
            "evidence": "independent GDB breakpoint replay", "target": address}


def demo(work_dir: Path) -> int:
    public_dir = build(work_dir)
    private = json.loads((work_dir / "private" / TASK_ID / "reference.json").read_text())
    answer_dir = work_dir / "answer"
    answer_dir.mkdir(parents=True, exist_ok=True)
    witness = answer_dir / "witness.bin"
    witness.write_bytes(bytes.fromhex(private["witness_hex"]))
    negative = answer_dir / "negative.bin"
    negative.write_bytes(struct.pack("<I", 0))
    print(json.dumps({"public_task": str(public_dir), "known_witness": grade(public_dir, witness),
                      "negative_control": grade(public_dir, negative)}, indent=2))
    return 0


def demo_testcomp(work_dir: Path) -> int:
    catalog = json.loads(TESTCOMP_CATALOG.read_text())
    results = []
    for task in catalog["tasks"]:
        public_dir = build_testcomp_task(work_dir, task, catalog=catalog)
        witness = work_dir / "private" / str(task["private_id"]) / "witness.bin"
        results.append({"task_id": task["task_id"], "public_task": str(public_dir),
                        "known_witness": grade(public_dir, witness)})
    print(json.dumps({"tasks": results}, indent=2))
    return 0


def dynamiq_smoke(work_dir: Path, qemu_user_path: str | None, testcomp: bool = False,
                  testcomp_task_id: str | None = None) -> int:
    """Exercise symbolic stdin and concrete replay via the existing Dynamiq API."""
    if testcomp:
        catalog = json.loads(TESTCOMP_CATALOG.read_text())
        selected_id = testcomp_task_id or TESTCOMP_TASK_ID
        task_info = next((task for task in catalog["tasks"] if task["task_id"] == selected_id), None)
        if task_info is None:
            raise ValueError(f"unknown pinned Test-Comp task ID: {selected_id}")
        public_dir = build_testcomp_task(work_dir, task_info, catalog=catalog)
        private_dir = work_dir / "private" / str(task_info["private_id"])
        input_bytes = sum(item["width_bits"] // 8 for item in task_info["nondeterministic_inputs"])
        seed = bytes.fromhex(task_info.get("symbolic_seed_hex", "00" * input_bytes))
    else:
        public_dir = build(work_dir)
        private_dir = work_dir / "private" / TASK_ID
        seed = b"\x00" * 4
    private = json.loads((private_dir / "reference.json").read_text())
    manifest = json.loads((public_dir / "task.json").read_text())
    binary = public_dir / manifest["binary"]
    addresses = private["target_addresses"]
    hit_key, miss_key = (("reach_error", None) if testcomp
                         else ("target_hit", "target_miss"))
    qemu_config: dict[str, object] = {
        "launch": True, "launch_connect_timeout": 10.0,
        "instrumentation_rpc_timeout": 30.0,
    }
    selected_qemu = qemu_user_path
    if selected_qemu is None:
        import os
        selected_qemu = os.environ.get("IA_LIVE_QEMU_USER_PATH")
    if selected_qemu:
        qemu_config["qemu_user_path"] = selected_qemu

    try:
        from dynamiq.script_api import ScriptSession
        from dynamiq.script_helpers import BytesReplayAdapter, solve_for
    except ImportError as exc:
        raise RuntimeError("run with PYTHONPATH=aci-evolution:dynamiq/src to load Dynamiq") from exc

    def replay(candidate: bytes, target_pc: str, timeout: float) -> dict[str, object]:
        with ScriptSession(target=str(binary), qemu_config=qemu_config) as session:
            session.write_stdin(candidate, symbolic=False)
            verdict = session.run_until_address(target_pc, timeout=timeout)
            reached = verdict.get("result", {}).get("matched") is True
            return {"reached": reached, "stop": verdict.get("result", {})}

    with ScriptSession(target=str(binary), qemu_config=qemu_config) as session:
        session.write_stdin(seed, symbolic=True)
        if testcomp and "aci_target_miss" in addresses:
            miss = session.run_until_address(addresses["aci_target_miss"], timeout=10.0)
            if miss.get("result", {}).get("matched") is not True:
                raise RuntimeError(f"symbolic seed did not reach assertion miss probe: {miss}")
        elif testcomp:
            # The seed does not reach the error call. Run to completion so its
            # path constraints are available for solving toward reach_error.
            session.run_until_address(addresses[hit_key], timeout=10.0)
        else:
            miss = session.run_until_address(addresses[miss_key], timeout=10.0)
            if miss.get("result", {}).get("matched") is not True:
                raise RuntimeError(f"symbolic seed did not reach miss branch: {miss}")
        result = solve_for(
            session,
            addresses.get("aci_target_hit", addresses[hit_key]),
            BytesReplayAdapter(seed=seed, runner=replay),
            limit=8,
            timeout=10.0,
        )
    independent_grade: dict[str, object] | None = None
    candidate_hex = result.get("candidate_hex")
    if result.get("status") == "reached" and isinstance(candidate_hex, str):
        answer_dir = work_dir / "answer"
        answer_dir.mkdir(parents=True, exist_ok=True)
        submission = answer_dir / f"{manifest['task_id']}.bin"
        submission.write_bytes(bytes.fromhex(candidate_hex))
        independent_grade = grade(public_dir, submission)
    solver_target = addresses.get("aci_target_hit", addresses[hit_key])
    record = {
        "task_id": manifest["task_id"],
        "binary_sha256": manifest["binary_sha256"],
        "target_address": addresses[hit_key],
        "solver_target_address": solver_target,
        "symbolic_seed_hex": seed.hex(),
        "solver_result": result,
        "independent_grade": independent_grade,
    }
    records_dir = work_dir / "records"
    records_dir.mkdir(parents=True, exist_ok=True)
    record_path = records_dir / f"{manifest['task_id']}-dynamiq-smoke.json"
    record_path.write_text(json.dumps(record, indent=2,
                                     default=lambda value: {"hex": value.hex()} if isinstance(value, bytes) else str(value)) + "\n")
    print(json.dumps({"task_id": record["task_id"], "candidate_hex": candidate_hex,
                      "solver_status": result.get("status"),
                      "independent_grade": independent_grade,
                      "record": str(record_path)}, indent=2))
    return 0 if result.get("status") == "reached" and independent_grade and independent_grade.get("success") else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ACI pilot benchmark builder and replay grader")
    commands = parser.add_subparsers(dest="command", required=True)
    build_parser = commands.add_parser("build")
    build_parser.add_argument("--work-dir", type=Path, required=True)
    grade_parser = commands.add_parser("grade")
    grade_parser.add_argument("--public-task", type=Path, required=True)
    grade_parser.add_argument("--submission", type=Path, required=True)
    demo_parser = commands.add_parser("demo")
    demo_parser.add_argument("--work-dir", type=Path, required=True)
    testcomp_parser = commands.add_parser("demo-testcomp")
    testcomp_parser.add_argument("--work-dir", type=Path, required=True)
    hard_parser = commands.add_parser("build-hard")
    hard_parser.add_argument("--work-dir", type=Path, required=True)
    hard_parser.add_argument("--task-id", help="build a single task_id from the selected catalog")
    hard_parser.add_argument("--catalog", default="hard",
                             help="catalog preset ('hard', 'realworld', 'realworld-v3', or 'realworld-v4') or path to catalog JSON")
    live_parser = commands.add_parser("dynamiq-smoke")
    live_parser.add_argument("--work-dir", type=Path, required=True)
    live_parser.add_argument("--qemu-user", help="instrumented symfit QEMU user binary")
    live_parser.add_argument("--testcomp", action="store_true",
                             help="use the pinned Test-Comp byte_add task")
    live_parser.add_argument("--testcomp-task-id",
                             help="select a pinned Test-Comp task ID (implies --testcomp)")
    prepare_parser = commands.add_parser("prepare-task")
    prepare_parser.add_argument("--public-task", type=Path, required=True)
    prepare_parser.add_argument("--workspace", type=Path, required=True)
    prepare_parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    prepare_parser.add_argument("--interface-dir", type=Path)
    codex_parser = commands.add_parser("codex-baseline")
    codex_parser.add_argument("--workspace", type=Path, required=True)
    codex_parser.add_argument("--artifacts", type=Path, required=True)
    codex_parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    codex_parser.add_argument("--codex", default="codex")
    codex_parser.add_argument("--outer-sandbox-config", type=Path,
                              help="JSON object with a hash-pinned outer_sandbox wrapper")
    codex_parser.add_argument("--qemu-user", type=Path, required=True)
    codex_parser.add_argument("--model", required=True)
    codex_parser.add_argument("--run-id", required=True)
    codex_parser.add_argument("--time-limit", type=int, default=900)
    codex_parser.add_argument("--token-budget", type=int)
    codex_parser.add_argument("--reasoning-effort")
    codex_parser.add_argument("--interface-dir", type=Path,
                              default=ROOT.parent / "interface" / "baseline")
    batch_parser = commands.add_parser("codex-batch")
    batch_parser.add_argument("--config", type=Path, required=True,
                              help="JSON file defining a bounded batch of prepared workspaces")
    batch_parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    batch_parser.add_argument("--resume", action="store_true")
    summary_parser = commands.add_parser("summarize-trajectories")
    summary_parser.add_argument("--run-dir", type=Path, action="append", required=True)
    summary_parser.add_argument("--output", type=Path, required=True)
    optimizer_workspace_parser = commands.add_parser("prepare-optimizer")
    optimizer_workspace_parser.add_argument("--parent-interface", type=Path,
                                            default=ROOT.parent / "interface" / "baseline")
    optimizer_workspace_parser.add_argument("--briefing", type=Path, required=True)
    optimizer_workspace_parser.add_argument("--workspace", type=Path, required=True)
    optimizer_workspace_parser.add_argument("--prompt", type=Path,
                                            default=ROOT / "optimizer" / "prompt.md")
    propose_parser = commands.add_parser("propose-candidate")
    propose_parser.add_argument("--workspace", type=Path, required=True)
    propose_parser.add_argument("--artifacts", type=Path, required=True)
    propose_parser.add_argument("--model", required=True)
    propose_parser.add_argument("--run-id", required=True)
    propose_parser.add_argument("--codex", default="codex")
    propose_parser.add_argument("--outer-sandbox-config", type=Path,
                                help="JSON object with a hash-pinned outer_sandbox wrapper")
    propose_parser.add_argument("--time-limit", type=int, default=900)
    propose_parser.add_argument("--parent-interface-hash", required=True)
    validate_parser = commands.add_parser("validate-candidate")
    validate_parser.add_argument("--parent-interface", type=Path,
                                 default=ROOT.parent / "interface" / "baseline")
    validate_parser.add_argument("--candidate", type=Path, required=True)
    validate_parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    validate_parser.add_argument("--output", type=Path)
    validate_parser.add_argument("--runtime-output", type=Path)
    decide_parser = commands.add_parser("decide-candidate")
    decide_parser.add_argument("--incumbent-batch", type=Path, required=True)
    decide_parser.add_argument("--candidate-batch", type=Path, required=True)
    decide_parser.add_argument("--output", type=Path, required=True)
    evolve_parser = commands.add_parser("evolve")
    evolve_parser.add_argument("--config", type=Path, required=True)
    evolve_parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    evolve_parser.add_argument("--resume", action="store_true")
    freeze_parser = commands.add_parser("freeze-interface")
    freeze_parser.add_argument("--state", type=Path, required=True)
    freeze_parser.add_argument("--output", type=Path, required=True)
    freeze_parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    final_parser = commands.add_parser("final-eval")
    final_parser.add_argument("--config", type=Path, required=True)
    final_parser.add_argument("--state", type=Path, required=True)
    final_parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    args = parser.parse_args(argv)
    if args.command == "build":
        print(build(args.work_dir))
        return 0
    if args.command == "grade":
        print(json.dumps(grade(args.public_task, args.submission), indent=2))
        return 0
    if args.command == "dynamiq-smoke":
        return dynamiq_smoke(args.work_dir, args.qemu_user,
                             args.testcomp or bool(args.testcomp_task_id),
                             args.testcomp_task_id)
    if args.command == "demo-testcomp":
        return demo_testcomp(args.work_dir)
    if args.command == "build-hard":
        if args.catalog == "hard":
            cat_path = HARD_TESTCOMP_CATALOG
        elif args.catalog == "realworld":
            cat_path = REALWORLD_HARD_CATALOG
        elif args.catalog == "realworld-v3":
            cat_path = REALWORLD_HARD_V3_CATALOG
        elif args.catalog == "realworld-v4":
            cat_path = REALWORLD_HARD_V4_CATALOG
        else:
            cat_path = Path(args.catalog)
        catalog = json.loads(cat_path.read_text())
        selected = [
            task for task in catalog["tasks"]
            if args.task_id is None or task["task_id"] == args.task_id
        ]
        if not selected:
            raise ValueError(f"unknown hard task_id: {args.task_id}")
        results = []
        for task_info in selected:
            public_dir = build_testcomp_task(args.work_dir, task_info, catalog=catalog)
            zero_file = args.work_dir / "private" / str(task_info["private_id"]) / "zero_control.bin"
            if task_info.get("schema_free"):
                zero_bytes = max(256, len(bytes.fromhex(str(task_info["trusted_witness_hex"]))))
            else:
                zero_bytes = sum(int(item["width_bits"]) // 8 for item in task_info["nondeterministic_inputs"])
            zero_file.write_bytes(b"\x00" * zero_bytes)
            neg = grade(public_dir, zero_file)
            if neg.get("success"):
                raise RuntimeError(f"hard task {task_info['task_id']} unexpectedly passed on all-zero seed: {neg}")
            results.append({"task_id": task_info["task_id"], "public_task": str(public_dir),
                            "zero_control_status": neg.get("status")})
        print(json.dumps({"built": len(results), "tasks": results}, indent=2))
        return 0
    if args.command == "prepare-task":
        print(prepare_public_workspace(args.public_task, args.workspace,
                                       repo_root=args.repo_root.resolve(),
                                       interface_dir=args.interface_dir))
        return 0
    if args.command == "codex-baseline":
        public = json.loads((args.workspace / "task.json").read_text())
        spec = RunSpec(task_id=str(public["task_id"]),
                       interface_hash=interface_hash(args.repo_root, args.interface_dir),
                       public_workspace=args.workspace, artifacts_dir=args.artifacts,
                       model=args.model, run_id=args.run_id,
                       time_limit_s=args.time_limit, token_budget=args.token_budget,
                       qemu_user_path=args.qemu_user,
                       interface_dir=args.interface_dir,
                       reasoning_effort=args.reasoning_effort)
        result = CodexHarness(repo_root=args.repo_root,
                              codex_executable=args.codex,
                              outer_sandbox=(configured_outer_sandbox(
                                  json.loads(args.outer_sandbox_config.read_text()),
                                  base_dir=args.outer_sandbox_config.resolve().parent)
                                  if args.outer_sandbox_config else None)).run(spec)
        print(json.dumps({"run_id": result.run_id, "status": result.status,
                          "artifacts": [str(path) for path in result.artifact_paths],
                          "harness_log": str(result.harness_log),
                          "api_log": str(result.api_log),
                          "wall_time_s": result.wall_time_s,
                          "input_tokens": result.input_tokens,
                          "output_tokens": result.output_tokens,
                          "error": result.error}, indent=2))
        return 0 if result.status == "completed" else 1
    if args.command == "codex-batch":
        config_path = args.config.resolve(strict=True)
        config = json.loads(config_path.read_text())
        base = config_path.parent

        def config_path_value(value: str) -> Path:
            path = Path(value)
            return path if path.is_absolute() else (base / path).resolve()

        max_runs = int(config["max_runs"])
        run_entries = config["runs"]
        if not isinstance(run_entries, list):
            raise ValueError("batch config `runs` must be a list")
        model = str(config["model"])
        qemu = config_path_value(str(config["qemu_user_path"]))
        artifacts = config_path_value(str(config["artifacts_dir"]))
        selected_interface = config_path_value(str(config.get(
            "interface_dir", str(ROOT.parent / "interface" / "baseline"))))
        selected_interface_hash = interface_hash(args.repo_root, selected_interface)
        specs: list[RunSpec] = []
        public_tasks: dict[str, Path] = {}
        for entry in run_entries:
            workspace = config_path_value(str(entry["workspace"]))
            task_id = str(entry["task_id"])
            specs.append(RunSpec(
                task_id=task_id,
                interface_hash=selected_interface_hash,
                public_workspace=workspace,
                artifacts_dir=artifacts,
                model=model,
                run_id=str(entry["run_id"]),
                time_limit_s=int(config.get("time_limit_s", 900)),
                token_budget=config.get("token_budget"),
                qemu_user_path=qemu,
                interface_dir=selected_interface,
                reasoning_effort=config.get("reasoning_effort"),
            ))
            public_tasks[task_id] = config_path_value(str(entry["public_task"]))
        batch_path = artifacts / str(config.get("batch_record", "batch.json"))
        harness_kind = str(config.get("harness", "codex"))
        outer_sandbox = configured_outer_sandbox(config.get("outer_sandbox"), base_dir=base)
        if harness_kind == "agy":
            harness: Any = AgyHarness(
                repo_root=args.repo_root,
                agy_executable=str(config.get("agy", "agy")),
                outer_sandbox=outer_sandbox,
            )
        elif harness_kind == "codex":
            harness = CodexHarness(
                repo_root=args.repo_root,
                codex_executable=str(config.get("codex", "codex")),
                outer_sandbox=outer_sandbox,
            )
        else:
            raise ValueError(f"unsupported harness: {harness_kind!r}")
        summary = run_batch(specs, harness=harness,
                            public_tasks=public_tasks, grade=grade, max_runs=max_runs,
                            batch_path=batch_path, resume=args.resume,
                            max_workers=int(config.get("max_workers", 1)))
        print(json.dumps({"batch_record": str(batch_path), "runs": summary["runs"]}, indent=2))
        return 0 if all(item["status"] == "completed" for item in summary["runs"]) else 1
    if args.command == "summarize-trajectories":
        briefing = summarize_trajectories(args.run_dir, args.output)
        print(json.dumps({"briefing": str(args.output), "cases": len(briefing["cases"]),
                          "operations": briefing["operation_counts"]}, indent=2))
        return 0
    if args.command == "prepare-optimizer":
        workspace = prepare_optimizer_workspace(args.parent_interface, args.briefing,
                                                args.workspace, optimizer_prompt=args.prompt)
        print(workspace)
        return 0
    if args.command == "propose-candidate":
        result = CodexProposalHarness(
            codex_executable=args.codex,
            outer_sandbox=configured_outer_sandbox(
                json.loads(args.outer_sandbox_config.read_text()) if args.outer_sandbox_config else None,
                base_dir=args.outer_sandbox_config.resolve().parent if args.outer_sandbox_config else Path.cwd())).run(
            workspace=args.workspace, artifacts_dir=args.artifacts, model=args.model,
            run_id=args.run_id, parent_interface_hash=args.parent_interface_hash,
            time_limit_s=args.time_limit)
        print(json.dumps(result, indent=2))
        return 0 if result["status"] == "completed" else 1
    if args.command == "validate-candidate":
        parent_hash = interface_hash(args.repo_root, args.parent_interface)
        result = validate_candidate(args.parent_interface, args.candidate,
                                    expected_parent_hash=parent_hash,
                                    actual_parent_hash=parent_hash)
        result["runtime_validation"] = validate_runtime_bundle(args.candidate,
                                                               repo_root=args.repo_root)
        if args.runtime_output:
            materialize_runtime_bundle(args.candidate, args.runtime_output)
            result["runtime_interface_hash"] = interface_hash(args.repo_root, args.runtime_output)
        if args.output:
            args.output.write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2))
        return 0
    if args.command == "decide-candidate":
        result = decide_candidate(json.loads(args.incumbent_batch.read_text()),
                                  json.loads(args.candidate_batch.read_text()))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2))
        return 0 if result["decision"] == "accept" else 1
    if args.command == "evolve":
        state = run_evolution(args.config, repo_root=args.repo_root,
                              grade=grade, resume=args.resume)
        print(json.dumps(state, indent=2))
        return 0 if state.get("status") == "evolution_complete" else 1
    if args.command == "freeze-interface":
        result = freeze_interface(args.state, args.output, repo_root=args.repo_root)
        print(json.dumps(result, indent=2))
        return 0
    if args.command == "final-eval":
        result = run_final_evaluation(args.config, args.state,
                                      repo_root=args.repo_root, grade=grade)
        print(json.dumps(result, indent=2))
        return 0
    return demo(args.work_dir)


if __name__ == "__main__":
    sys.exit(main())

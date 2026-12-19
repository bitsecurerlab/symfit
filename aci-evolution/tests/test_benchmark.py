from __future__ import annotations

import json
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from aci_evolution.__main__ import build, build_testcomp_task, grade


@unittest.skipUnless(shutil.which("gcc") and shutil.which("gdb") and shutil.which("nm")
                     and shutil.which("strip") and shutil.which("readelf")
                     and shutil.which("strings"),
                     "requires gcc, binutils and gdb")
class BenchmarkSmokeTest(unittest.TestCase):
    def test_public_private_separation_and_replay_grading(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-evolution-test-") as temporary:
            root = Path(temporary)
            public = build(root)
            private = root / "private" / "case_0001"
            manifest = json.loads((public / "task.json").read_text())
            reference = json.loads((private / "reference.json").read_text())
            self.assertNotIn("witness", json.dumps(manifest))
            self.assertTrue((private / "reference.elf").exists())
            self.assertEqual(manifest["binary_sha256"], reference["binary_sha256"])
            public_symbols = subprocess.run(["nm", str(public / "target.elf")], check=True,
                                            capture_output=True, text=True).stdout
            public_sections = subprocess.run(["readelf", "-S", str(public / "target.elf")], check=True,
                                             capture_output=True, text=True).stdout
            self.assertNotIn("target_hit", public_symbols)
            self.assertNotIn("target_miss", public_symbols)
            self.assertNotIn(".debug_info", public_sections)
            good = root / "good.bin"
            good.write_bytes(bytes.fromhex(reference["witness_hex"]))
            bad = root / "bad.bin"
            bad.write_bytes(struct.pack("<I", 0))
            malformed = root / "malformed.bin"
            malformed.write_bytes(b"x")
            self.assertTrue(grade(public, good)["success"])
            self.assertFalse(grade(public, bad)["success"])
            self.assertEqual(grade(public, bad)["status"], "wrong_input")
            self.assertEqual(grade(public, malformed)["status"], "invalid_submission")
            oversized = root / "oversized.bin"
            oversized.write_bytes(b"x" * 1024 * 1024)
            self.assertEqual(grade(public, oversized)["status"], "invalid_submission")
            self.assertEqual(grade(public, root / "missing.bin")["status"], "invalid_submission")
            command_like_name = root / "answer\nquit\n"
            command_like_name.write_bytes(good.read_bytes())
            self.assertTrue(grade(public, command_like_name)["success"])

    def test_pinned_testcomp_case_witness_replays_without_private_metadata(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-testcomp-test-") as temporary:
            root = Path(temporary)
            catalog_path = Path(__file__).resolve().parents[1] / "benchmark" / "catalog.json"
            catalog = json.loads(catalog_path.read_text())
            self.assertEqual(len(catalog["tasks"]), 26)
            self.assertEqual(len({task["task_id"] for task in catalog["tasks"]}), 26)
            self.assertEqual(len({task["source_family"] for task in catalog["tasks"]}), 7)
            exclusions = {item["source_path"]: item["reason"]
                          for item in catalog["exclusions"]}
            self.assertIn("c/loops/terminator_02-1.c", exclusions)
            self.assertIn("no unreach-call property", exclusions["c/loops/terminator_02-1.c"])
            for task in catalog["tasks"]:
                with self.subTest(task=task["task_id"]):
                    public = build_testcomp_task(root, task, catalog=catalog)
                    private = root / "private" / task["private_id"]
                    manifest = json.loads((public / "task.json").read_text())
                    reference = json.loads((private / "reference.json").read_text())
                    public_text = json.dumps(manifest)
                    self.assertNotIn(Path(task["source_path"]).stem, public_text)
                    self.assertNotIn("witness", public_text)
                    self.assertEqual(manifest["input"]["exact_bytes"],
                                     sum(item["width_bits"] // 8
                                         for item in task["nondeterministic_inputs"]))
                    self.assertEqual(manifest["input"]["fields"], [
                        {"index": index, "width_bits": item["width_bits"],
                         "encoding": item["encoding"]}
                        for index, item in enumerate(task["nondeterministic_inputs"])
                    ])
                    self.assertNotIn("symbol", json.dumps(manifest))
                    self.assertEqual(manifest["binary_sha256"], reference["public_binary_sha256"])
                    self.assertEqual(reference["build"]["flags"], [
                        "-std=gnu11", "-O0", "-g", "-DNDEBUG", "-fno-pie", "-no-pie", "-fno-omit-frame-pointer",
                    ])
                    self.assertEqual(reference["build"]["toolchain_pin"], {
                        "gcc": "13.3.0", "binutils": "2.42",
                    })
                    self.assertEqual(reference["build"]["target"], "x86_64 Linux, LP64, non-PIE")
                    self.assertEqual(len(reference["build"]["adapter_sha256"]), 64)
                    self.assertIn("reach_error", reference["target_addresses"])
                    self.assertTrue(grade(public, private / "witness.bin")["success"])
                    public_strings = subprocess.run(["strings", str(public / "target.elf")], check=True,
                                                    capture_output=True, text=True).stdout
                    self.assertNotIn(Path(task["source_path"]).name, public_strings)
                    self.assertNotIn(task.get("diagnostic_source_name", Path(task["source_path"]).name),
                                     public_strings)
                    self.assertNotIn("testcomp26", public_strings)
                    short_run = subprocess.run([str(public / "target.elf")], input=b"",
                                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                               check=False)
                    self.assertEqual(short_run.returncode, 86)

    def test_replay_timeout_is_reported_as_infrastructure_timeout(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-timeout-test-") as temporary:
            root = Path(temporary)
            public = build(root)
            answer = root / "answer.bin"
            answer.write_bytes(struct.pack("<I", 0x51A7C0DE))
            slow_gdb = root / "slow-gdb"
            slow_gdb.write_text("#!/bin/sh\nexec sleep 2\n")
            slow_gdb.chmod(0o755)
            result = grade(public, answer, gdb=str(slow_gdb), timeout_s=0.05)
            self.assertEqual(result["status"], "timeout")

    def test_grade_accepts_variable_length_input_when_exact_bytes_is_null(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-varlen-test-") as temporary:
            root = Path(temporary)
            public = build(root)
            manifest_path = public / "task.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["input"] = {"channel": "stdin", "exact_bytes": None, "max_bytes": 65536}
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
            answer = root / "answer.bin"
            answer.write_bytes(struct.pack("<I", 0x51A7C0DE) + b"\x00\x00")
            self.assertTrue(grade(public, answer)["success"])
            empty = root / "empty.bin"
            empty.write_bytes(b"")
            self.assertEqual(grade(public, empty)["status"], "invalid_submission")

    def test_hard_testcomp_catalog_builds_o2_and_rejects_zero_control(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-hard-test-") as temporary:
            root = Path(temporary)
            catalog_path = Path(__file__).resolve().parents[1] / "benchmark" / "hard_catalog.json"
            catalog = json.loads(catalog_path.read_text())
            self.assertEqual(len(catalog["tasks"]), 12)
            self.assertEqual(len({task["task_id"] for task in catalog["tasks"]}), 12)
            self.assertEqual(len({task["source_family"] for task in catalog["tasks"]}), 6)
            for task in catalog["tasks"]:
                with self.subTest(task=task["task_id"]):
                    public = build_testcomp_task(root, task, catalog=catalog)
                    private = root / "private" / task["private_id"]
                    reference = json.loads((private / "reference.json").read_text())
                    self.assertEqual(reference["build"]["optimization"], "O2")
                    self.assertTrue(grade(public, private / "witness.bin")["success"])
                    zero_file = private / "zero.bin"
                    zero_bytes = sum(item["width_bits"] // 8 for item in task["nondeterministic_inputs"])
                    zero_file.write_bytes(b"\x00" * zero_bytes)
                    zero_verdict = grade(public, zero_file)
                    self.assertFalse(zero_verdict["success"])
                    public_strings = subprocess.run(["strings", str(public / "target.elf")], check=True,
                                                    capture_output=True, text=True).stdout
                    self.assertNotIn(Path(task["source_path"]).name, public_strings)
                    self.assertNotIn("testcomp26", public_strings)

    def test_realworld_hard_catalog_builds_schema_free_o2_and_rejects_zero_control(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-rw-hard-test-") as temporary:
            root = Path(temporary)
            catalog_path = Path(__file__).resolve().parents[1] / "benchmark" / "realworld_hard_catalog.json"
            catalog = json.loads(catalog_path.read_text())
            self.assertEqual(len(catalog["tasks"]), 12)
            self.assertEqual(len({task["task_id"] for task in catalog["tasks"]}), 12)
            self.assertEqual(len({task["source_family"] for task in catalog["tasks"]}), 6)
            for task in catalog["tasks"]:
                with self.subTest(task=task["task_id"]):
                    public = build_testcomp_task(root, task, catalog=catalog)
                    manifest = json.loads((public / "task.json").read_text())
                    self.assertIsNone(manifest["input"]["exact_bytes"])
                    self.assertNotIn("fields", manifest["input"])
                    self.assertNotIn("encoding", manifest["input"])
                    private = root / "private" / task["private_id"]
                    reference = json.loads((private / "reference.json").read_text())
                    self.assertEqual(reference["build"]["optimization"], "O2")
                    self.assertTrue(grade(public, private / "witness.bin")["success"])
                    zero_file = private / "zero.bin"
                    zero_file.write_bytes(b"\x00" * 512)
                    self.assertFalse(grade(public, zero_file)["success"])
                    public_strings = subprocess.run(["strings", str(public / "target.elf")], check=True,
                                                    capture_output=True, text=True).stdout
                    self.assertNotIn(Path(task["source_path"]).name, public_strings)
                    self.assertNotIn("testcomp26", public_strings)

    def test_realworld_hard_v3_catalog_builds_schema_free_o2_and_rejects_zero_control(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-rw-v3-test-") as temporary:
            root = Path(temporary)
            catalog_path = Path(__file__).resolve().parents[1] / "benchmark" / "realworld_hard_v3_catalog.json"
            catalog = json.loads(catalog_path.read_text())
            self.assertEqual(len(catalog["tasks"]), 6)
            self.assertEqual(len({task["task_id"] for task in catalog["tasks"]}), 6)
            self.assertEqual(len({task["source_family"] for task in catalog["tasks"]}), 6)
            for task in catalog["tasks"]:
                with self.subTest(task=task["task_id"]):
                    public = build_testcomp_task(root, task, catalog=catalog)
                    manifest = json.loads((public / "task.json").read_text())
                    self.assertIsNone(manifest["input"]["exact_bytes"])
                    self.assertNotIn("fields", manifest["input"])
                    self.assertNotIn("encoding", manifest["input"])
                    private = root / "private" / task["private_id"]
                    reference = json.loads((private / "reference.json").read_text())
                    self.assertEqual(reference["build"]["optimization"], "O2")
                    self.assertTrue(grade(public, private / "witness.bin")["success"])
                    zero_file = private / "zero.bin"
                    zero_file.write_bytes(b"\x00" * 512)
                    self.assertFalse(grade(public, zero_file)["success"])
                    public_strings = subprocess.run(["strings", str(public / "target.elf")], check=True,
                                                    capture_output=True, text=True).stdout
                    self.assertNotIn(Path(task["source_path"]).name, public_strings)
                    self.assertNotIn("testcomp26", public_strings)

    def test_realworld_hard_v4_catalog_builds_schema_free_o2_and_rejects_zero_control(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-rw-v4-test-") as temporary:
            root = Path(temporary)
            catalog_path = Path(__file__).resolve().parents[1] / "benchmark" / "realworld_hard_v4_catalog.json"
            catalog = json.loads(catalog_path.read_text())
            self.assertEqual(len(catalog["tasks"]), 6)
            self.assertEqual(len({task["task_id"] for task in catalog["tasks"]}), 6)
            self.assertEqual(len({task["source_family"] for task in catalog["tasks"]}), 6)
            for task in catalog["tasks"]:
                with self.subTest(task=task["task_id"]):
                    public = build_testcomp_task(root, task, catalog=catalog)
                    manifest = json.loads((public / "task.json").read_text())
                    self.assertIsNone(manifest["input"]["exact_bytes"])
                    self.assertNotIn("fields", manifest["input"])
                    self.assertNotIn("encoding", manifest["input"])
                    private = root / "private" / task["private_id"]
                    reference = json.loads((private / "reference.json").read_text())
                    self.assertEqual(reference["build"]["optimization"], "O2")
                    self.assertTrue(grade(public, private / "witness.bin")["success"])
                    zero_file = private / "zero.bin"
                    zero_file.write_bytes(b"\x00" * 512)
                    self.assertFalse(grade(public, zero_file)["success"])
                    public_strings = subprocess.run(["strings", str(public / "target.elf")], check=True,
                                                    capture_output=True, text=True).stdout
                    self.assertNotIn(Path(task["source_path"]).name, public_strings)
                    self.assertNotIn("testcomp26", public_strings)
                    self.assertNotIn("aci_run_payload", public_strings)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import hashlib
import importlib
import json
import os
import shutil
import subprocess
import tempfile
import tomllib
import unittest
import sys
from unittest import mock
from pathlib import Path

from aci_evolution.runner.agy import AgyHarness, AgyProposalHarness
from aci_evolution.runner.codex import CodexHarness, CodexProposalHarness, build_codex_command
from aci_evolution.runner.batch import run_batch
from aci_evolution.runner.contracts import RunResult, RunSpec
from aci_evolution.runner.interface import interface_hash, mcp_interface_hash
from aci_evolution.runner.workspace import prepare_public_workspace
from aci_evolution.runner.sandbox import AgySandbox, BubblewrapSandbox, configured_outer_sandbox

REPO_ROOT = Path(__file__).resolve().parents[2]


class RunnerSmokeTest(unittest.TestCase):
    def test_outer_sandbox_wrapper_is_hash_pinned_and_prepended(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-wrapper-test-") as temporary:
            root = Path(temporary)
            wrapper = root / "wrapper"
            wrapper.write_text("#!/bin/sh\nexec \"$@\"\n")
            wrapper.chmod(0o700)
            digest = hashlib.sha256(wrapper.read_bytes()).hexdigest()
            wrap = configured_outer_sandbox(
                {"executable": "wrapper", "sha256": digest, "args": ["--isolate"]},
                base_dir=root,
            )
            self.assertEqual(wrap(["codex", "exec"]), [str(wrapper), "--isolate", "codex", "exec"])
            wrapper.write_text("#!/bin/sh\nexit 1\n")
            with self.assertRaisesRegex(ValueError, "hash changed"):
                wrap(["codex"])

    def test_bubblewrap_outer_sandbox_validates_controller_home_and_wraps_native_codex(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-bwrap-cfg-") as temporary:
            root = Path(temporary)
            home = root / "controller-home"
            home.mkdir(mode=0o755)
            with self.assertRaisesRegex(ValueError, "mode 0700"):
                configured_outer_sandbox({"kind": "bubblewrap", "controller_home": "controller-home"}, base_dir=root)
            home.chmod(0o700)
            symlink_home = root / "home-link"
            symlink_home.symlink_to(home)
            with self.assertRaisesRegex(ValueError, "symlink"):
                configured_outer_sandbox({"kind": "bubblewrap", "controller_home": "home-link"}, base_dir=root)
            with self.assertRaisesRegex(ValueError, "unsupported bubblewrap"):
                configured_outer_sandbox(
                    {"kind": "bubblewrap", "controller_home": "controller-home", "extra": 1},
                    base_dir=root,
                )
            sandbox = configured_outer_sandbox({"kind": "bubblewrap", "controller_home": "controller-home"}, base_dir=root)
            self.assertIsInstance(sandbox, BubblewrapSandbox)
            assert isinstance(sandbox, BubblewrapSandbox)

            workspace = root / "workspace"
            workspace.mkdir()
            protected = workspace / "task.json"
            protected.write_text("{}")
            run_dir = root / "run"
            run_dir.mkdir()
            schema = root / "schema.json"
            schema.write_text("{}")
            tool = root / "tool"
            tool.write_bytes(b"tool")
            script_codex = root / "codex.js"
            script_codex.write_text("#!/usr/bin/env node\n")
            with self.assertRaisesRegex(ValueError, "native Codex ELF"):
                sandbox.wrap([str(script_codex), "exec"], workspace=workspace, run_dir=run_dir,
                             controller_files=(schema,), time_limit_s=30)
            with self.assertRaisesRegex(ValueError, "absolute"):
                sandbox.wrap(["codex", "exec"], workspace=workspace, run_dir=run_dir,
                             controller_files=(schema,), time_limit_s=30)

            elf_codex = root / "codex-elf"
            elf_codex.write_bytes(b"\x7fELFmock")
            code_mode_host = root / "codex-code-mode-host"
            code_mode_host.write_bytes(b"\x7fELFhelper")
            wrapped = sandbox.wrap(
                [str(elf_codex), "exec", "--json", "prompt"],
                workspace=workspace, run_dir=run_dir, controller_files=(schema,),
                tool_files=(tool,), protected=(protected,), time_limit_s=45,
                tool_env={"PYTHONPATH": "/custom"},
            )
            self.assertIn("/usr/bin/systemd-run", wrapped)
            self.assertIn("--property=RuntimeMaxSec=45s", wrapped)
            self.assertIn("/usr/bin/bwrap", wrapped)
            self.assertIn("--bind", wrapped)
            self.assertIn("/home/aci-controller", wrapped)
            self.assertIn(str(code_mode_host), wrapped)
            self.assertIn('default_permissions="aci"', wrapped)
            self.assertIn("PYTHONPATH", wrapped)
            self.assertEqual(wrapped[-2:], ["--json", "prompt"])

    def test_interface_hash_tracks_the_public_tool_schema(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        baseline = repo_root / "aci-evolution" / "interface" / "baseline"
        digest = mcp_interface_hash(repo_root)
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, mcp_interface_hash(repo_root))
        with tempfile.TemporaryDirectory(prefix="aci-interface-hash-") as temporary:
            candidate = Path(temporary) / "candidate"
            shutil.copytree(baseline, candidate)
            (candidate / "README.md").write_text("candidate documentation\n")
            self.assertNotEqual(digest, interface_hash(repo_root, candidate))

    def _public_task(self, root: Path) -> Path:
        task = root / "public-source"
        task.mkdir()
        binary = task / "target.elf"
        binary.write_bytes(b"public-elf")
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        (task / "task.json").write_text(json.dumps({
            "task_id": "case_0001", "binary": "target.elf", "binary_sha256": digest,
            "input": {"exact_bytes": 1, "max_bytes": 1},
        }))
        (root / "private").mkdir()
        (root / "private" / "reference.json").write_text('{"witness":"hidden"}')
        (root / "private" / "testcomp-source.c").write_text(
            "/* trusted-source-sentinel */\nint hidden_reference(void) { return 42; }\n"
        )
        return task

    def test_prepare_copies_only_public_task_and_approved_dynamiq_docs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-prepare-test-") as temporary:
            root = Path(temporary)
            task = self._public_task(root)
            workspace = prepare_public_workspace(task, root / "solver", repo_root=Path(__file__).resolve().parents[2])
            self.assertEqual((workspace / "target.elf").stat().st_mode & 0o777, 0o555)
            self.assertTrue((workspace / "target.elf").exists())
            self.assertTrue((workspace / "docs" / "dynamiq-mcp.md").exists())
            self.assertTrue((workspace / "interface" / "aci_interface" / "__init__.py").exists())
            self.assertFalse((workspace / "private").exists())
            self.assertFalse(list(workspace.rglob("reference.json")))
            self.assertFalse(list(workspace.rglob("testcomp-source.c")))
            self.assertNotIn("trusted-source-sentinel", "\n".join(
                path.read_text(errors="ignore") for path in workspace.rglob("*") if path.is_file()
            ))
            self.assertEqual(
                {path.relative_to(workspace).as_posix() for path in workspace.rglob("*") if path.is_file()},
                {"target.elf", "task.json", "README.md",
                 "docs/dynamiq-mcp.md", "docs/dynamiq-scripting.md",
                 "docs/references/debugging.md", "docs/references/symbolic.md",
                 "docs/references/system-and-tracing.md",
                 "interface/README.md", "interface/aci_interface/__init__.py"},
            )
            self.assertTrue(os.access(workspace / "answer", os.W_OK))
            with self.assertRaises(FileExistsError):
                prepare_public_workspace(task, workspace, repo_root=Path(__file__).resolve().parents[2])

    def test_prepare_rejects_symlinked_public_binary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-symlink-test-") as temporary:
            root = Path(temporary)
            task = root / "public-source"
            task.mkdir()
            outside = root / "outside.elf"
            outside.write_bytes(b"public-elf")
            (task / "target.elf").symlink_to(outside)
            digest = hashlib.sha256(outside.read_bytes()).hexdigest()
            (task / "task.json").write_text(json.dumps({
                "task_id": "case_0001", "binary": "target.elf", "binary_sha256": digest,
            }))
            with self.assertRaisesRegex(ValueError, "binary"):
                prepare_public_workspace(task, root / "solver",
                                         repo_root=Path(__file__).resolve().parents[2])

    def test_run_id_must_be_a_safe_path_component(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-run-id-test-") as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(ValueError, "safe path component"):
                RunSpec("case_0001", "baseline", root, root / "artifacts",
                        "fixed-model", "../escape")

    def test_real_codex_harnesses_refuse_to_run_without_outer_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-isolation-gate-") as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            workspace.mkdir()
            spec = RunSpec("case_0001", "baseline", workspace, root / "artifacts",
                           "fixed-model", "isolated-run")
            with self.assertRaisesRegex(RuntimeError, "verified outer sandbox"):
                CodexHarness(repo_root=REPO_ROOT).run(spec)
            proposal_workspace = root / "proposal"
            proposal_workspace.mkdir()
            with self.assertRaisesRegex(RuntimeError, "verified outer sandbox"):
                CodexProposalHarness().run(
                    workspace=proposal_workspace, artifacts_dir=root / "proposal-artifacts",
                    model="fixed-model", run_id="isolated-proposal",
                    parent_interface_hash="a" * 64,
                )

    def test_batch_controller_is_sequential_bounded_and_grades_artifact(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-batch-test-") as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            answer_dir = workspace / "answer"
            answer_dir.mkdir(parents=True)
            task_dir = root / "public"
            task_dir.mkdir()
            binary = task_dir / "target.elf"
            binary.write_bytes(b"public-target")
            binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
            (task_dir / "task.json").write_text(json.dumps({
                "binary": "target.elf", "binary_sha256": binary_hash,
            }))
            qemu = root / "qemu-user"
            qemu.write_bytes(b"qemu-one")
            records = root / "records"
            run_dir = records / "run-1"
            harness_log = run_dir / "harness.jsonl"
            api_log = run_dir / "dynamiq.jsonl"

            class FakeHarness:
                calls = 0

                def run(self, spec: RunSpec) -> RunResult:
                    self.calls += 1
                    run_dir.mkdir(parents=True)
                    harness_log.touch()
                    api_log.touch()
                    (spec.public_workspace / "answer" / "input.bin").write_bytes(b"X")
                    return RunResult(spec.run_id, "completed", [spec.public_workspace / "answer" / "input.bin"],
                                     harness_log, api_log, 1.5, 5, 2)

            spec = RunSpec("case_0001", "if-hash", workspace, records,
                           "fixed-model", "run-1", qemu_user_path=qemu)
            fake = FakeHarness()
            batch = run_batch([spec], harness=fake, public_tasks={"case_0001": task_dir},
                              grade=lambda task, answer: {"status": "success", "success": True},
                              max_runs=1, batch_path=root / "batch.json")
            self.assertEqual(fake.calls, 1)
            self.assertTrue(batch["runs"][0]["grade"]["success"])
            self.assertIs(batch["runs"][0]["dynamiq_used"], False)
            self.assertEqual(batch["runs"][0]["api_call_count"], 0)
            self.assertEqual(batch["runs"][0]["mcp_api_call_count"], 0)
            self.assertIsNone(batch["runs"][0]["script_api_call_count"])
            self.assertTrue((run_dir / "evaluation.json").exists())
            resumed = run_batch([spec], harness=fake, public_tasks={"case_0001": task_dir},
                                grade=lambda task, answer: {}, max_runs=1,
                                batch_path=root / "resume-same.json", resume=True)
            self.assertEqual(fake.calls, 1)
            self.assertTrue(resumed["runs"][0]["run_specification_fingerprint"])
            self.assertEqual(resumed["runs"][0]["task_manifest_sha256"],
                             hashlib.sha256((task_dir / "task.json").read_bytes()).hexdigest())
            changed_budget = RunSpec("case_0001", "if-hash", workspace, records,
                                     "fixed-model", "run-1", token_budget=12)
            with self.assertRaisesRegex(ValueError, "cached evaluation"):
                run_batch([changed_budget], harness=fake, public_tasks={"case_0001": task_dir},
                          grade=lambda task, answer: {}, max_runs=1,
                          batch_path=root / "resume-changed-budget.json", resume=True)
            changed_limit = RunSpec("case_0001", "if-hash", workspace, records,
                                    "fixed-model", "run-1", time_limit_s=30)
            with self.assertRaisesRegex(ValueError, "cached evaluation"):
                run_batch([changed_limit], harness=fake, public_tasks={"case_0001": task_dir},
                          grade=lambda task, answer: {}, max_runs=1,
                          batch_path=root / "resume-changed-time.json", resume=True)
            qemu.write_bytes(b"qemu-two")
            with self.assertRaisesRegex(ValueError, "cached evaluation"):
                run_batch([spec], harness=fake, public_tasks={"case_0001": task_dir},
                          grade=lambda task, answer: {}, max_runs=1,
                          batch_path=root / "resume-changed-qemu.json", resume=True)
            qemu.write_bytes(b"qemu-one")
            changed_manifest = {"binary": "target.elf", "binary_sha256": binary_hash,
                                "input": {"exact_bytes": 2}}
            (task_dir / "task.json").write_text(json.dumps(changed_manifest))
            with self.assertRaisesRegex(ValueError, "cached evaluation"):
                run_batch([spec], harness=fake, public_tasks={"case_0001": task_dir},
                          grade=lambda task, answer: {}, max_runs=1,
                          batch_path=root / "resume-changed-manifest.json", resume=True)
            (task_dir / "task.json").write_text(json.dumps({
                "binary": "target.elf", "binary_sha256": binary_hash,
            }))
            binary.write_bytes(b"changed-public-target")
            (task_dir / "task.json").write_text(json.dumps({
                "binary": "target.elf", "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            }))
            with self.assertRaisesRegex(ValueError, "cached evaluation"):
                run_batch([spec], harness=fake, public_tasks={"case_0001": task_dir},
                          grade=lambda task, answer: {}, max_runs=1,
                          batch_path=root / "resume-changed-binary.json", resume=True)
            with self.assertRaisesRegex(ValueError, "configured maximum"):
                run_batch([spec, spec], harness=fake,
                          public_tasks={"case_0001": task_dir},
                          grade=lambda task, answer: {}, max_runs=1,
                          batch_path=root / "too-many.json")

    def test_batch_reports_dynamiq_used_across_mcp_script_and_missing_logs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-usage-test-") as temporary:
            root = Path(temporary)
            task_dir = self._public_task(root)
            qemu = root / "qemu-user"
            qemu.write_bytes(b"qemu-one")

            def run_case(run_id: str, *, mcp_lines: list[dict] | None,
                         script_lines: list[dict] | None) -> dict:
                workspace = root / f"ws-{run_id}"
                (workspace / "answer").mkdir(parents=True)
                records = root / f"rec-{run_id}"
                run_dir = records / run_id
                harness_log = run_dir / "harness.jsonl"
                api_log = run_dir / "dynamiq.jsonl"
                script_log = run_dir / "dynamiq-script.jsonl"

                class FakeHarness:
                    def run(self, spec: RunSpec) -> RunResult:
                        run_dir.mkdir(parents=True)
                        harness_log.touch()
                        if mcp_lines is not None:
                            api_log.write_text("".join(json.dumps(item) + "\n" for item in mcp_lines))
                        actual_script = None
                        if script_lines is not None:
                            script_log.write_text("".join(json.dumps(item) + "\n" for item in script_lines))
                            actual_script = script_log
                        return RunResult(spec.run_id, "completed", [], harness_log, api_log,
                                         1.0, 5, 2, None, actual_script)

                spec = RunSpec("case_0001", "if-hash", workspace, records,
                               "fixed-model", run_id, qemu_user_path=qemu)
                return run_batch([spec], harness=FakeHarness(),
                                 public_tasks={"case_0001": task_dir},
                                 grade=lambda task, answer: {"status": "wrong_input", "success": False},
                                 max_runs=1, batch_path=records / "batch.json")["runs"][0]

            missing = run_case("missing", mcp_lines=None, script_lines=None)
            self.assertIsNone(missing["dynamiq_used"])
            self.assertIsNone(missing["api_call_count"])

            mcp_only = run_case("mcp-only", mcp_lines=[{"operation": "start", "result_status": "ok"}],
                                script_lines=None)
            self.assertIs(mcp_only["dynamiq_used"], True)
            self.assertEqual(mcp_only["api_call_count"], 1)
            self.assertEqual(mcp_only["mcp_api_call_count"], 1)
            self.assertIsNone(mcp_only["script_api_call_count"])

            both = run_case("both",
                            mcp_lines=[{"operation": "start", "result_status": "ok"}],
                            script_lines=[{"operation": "advance", "result_status": "error"}])
            self.assertIs(both["dynamiq_used"], True)
            self.assertEqual(both["api_call_count"], 2)
            self.assertEqual(both["api_error_count"], 1)

    def test_codex_command_uses_json_ephemeral_sandbox_and_one_network_isolated_mcp(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-command-test-") as temporary:
            root = Path(temporary)
            workspace = self._public_task(root)
            (root / "artifacts").mkdir()
            (root / "artifacts" / "run-1").mkdir()
            qemu = root / "symfit-x86_64"
            qemu.write_bytes(b"qemu")
            spec = RunSpec("case_0001", "baseline", workspace, root / "artifacts",
                           "fixed-model", "run-1", qemu_user_path=qemu)
            command = build_codex_command(spec, api_log=root / "artifacts" / "run-1" / "dynamiq.jsonl",
                                          repo_root=Path(__file__).resolve().parents[2],
                                          final_message=root / "final.json")
            self.assertIn("--json", command)
            self.assertIn("--ephemeral", command)
            self.assertIn("--ignore-user-config", command)
            self.assertIn("workspace-write", command)
            self.assertIn("sandbox_workspace_write.network_access=false", command)
            override = next(item for item in command if item.startswith("mcp_servers.dynamiq="))
            config = tomllib.loads(override)
            mcp = config["mcp_servers"]["dynamiq"]
            self.assertEqual(mcp["command"], "/usr/bin/env")
            self.assertIn("/usr/bin/systemd-run", mcp["args"])
            self.assertIn("--property=MemoryMax=8G", mcp["args"])
            self.assertIn("--property=RuntimeMaxSec=900s", mcp["args"])
            self.assertFalse(any(arg.startswith("--as=") for arg in mcp["args"]))
            self.assertIn("/usr/bin/bwrap", mcp["args"])
            self.assertNotIn("--die-with-parent", mcp["args"])
            self.assertIn("--symlink", mcp["args"])
            self.assertIn("--unshare-net", mcp["args"])
            self.assertIn("--nproc=64:64", mcp["args"])
            self.assertGreater(mcp["args"].index("--nproc=64:64"),
                               mcp["args"].index("/usr/bin/bwrap"))
            self.assertIn("--cpu=900:900", mcp["args"])
            self.assertIn("--fsize=67108864:67108864", mcp["args"])
            self.assertIn("/aci/adapter/mcp_adapter.py", mcp["args"])
            self.assertIn("/aci/interface", mcp["args"])
            self.assertIn(str(qemu), mcp["args"])
            self.assertEqual(mcp["default_tools_approval_mode"], "approve")
            log_index = mcp["args"].index("DYNAMIQ_API_LOG")
            self.assertEqual(mcp["args"][log_index + 1], "/artifacts/run-1/dynamiq.jsonl")
            self.assertNotIn("aci-evolution/benchmark", override)

            bwrap_command = build_codex_command(
                spec, api_log=root / "artifacts" / "run-1" / "dynamiq.jsonl",
                repo_root=Path(__file__).resolve().parents[2],
                final_message=root / "final.json", bubblewrap_sandbox=True,
            )
            self.assertNotIn("workspace-write", bwrap_command)
            self.assertIn('approval_policy="never"', bwrap_command)
            bwrap_override = next(item for item in bwrap_command if item.startswith("mcp_servers.dynamiq="))
            bwrap_mcp = tomllib.loads(bwrap_override)["mcp_servers"]["dynamiq"]
            self.assertEqual(bwrap_mcp["command"], "/usr/bin/prlimit")
            self.assertNotIn("/usr/bin/systemd-run", bwrap_mcp["args"])
            self.assertIn("/usr/bin/bwrap", bwrap_mcp["args"])
            self.assertEqual(bwrap_mcp["default_tools_approval_mode"], "approve")

    def test_mcp_adapter_registers_and_dispatches_candidate_tools(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-plugin-test-") as temporary:
            root = Path(temporary)
            interface = root / "interface"
            package = interface / "aci_interface"
            package.mkdir(parents=True)
            (package / "__init__.py").write_text(
                "def mcp_tools():\n"
                "    return [{'name':'aci_ping','description':'Test extension',"
                "'inputSchema':{'type':'object','properties':{}}}]\n"
                "def call_tool(name, arguments, session):\n"
                "    return {'ok': True, 'command': name, 'result': {'pong': True}}\n"
            )
            adapter_dir = REPO_ROOT / "aci-evolution" / "aci_evolution" / "runner"
            dynamiq_src = REPO_ROOT / "dynamiq" / "src"
            old_path = list(sys.path)
            sys.path[:0] = [str(adapter_dir), str(dynamiq_src), str(interface)]
            try:
                adapter = importlib.import_module("mcp_adapter")
                server = adapter.InterfaceMcpServer()
                tools = server.handle_request({"jsonrpc": "2.0", "id": 1,
                                               "method": "tools/list", "params": {}})
                self.assertIn("aci_ping", {tool["name"] for tool in tools["result"]["tools"]})
                server._session = object()
                result = server._call_tool("aci_ping", {})
                self.assertEqual(result["structuredContent"]["result"]["pong"], True)

                class FakeBreakSession:
                    def __init__(self) -> None:
                        self.seen = None
                        self.started_qemu_config = None
                        self.breakpoints = [0x4011D6]

                    def start(self, target, args=None, cwd=None, qemu_config=None):
                        self.started_qemu_config = dict(qemu_config or {})
                        return {
                            "ok": True,
                            "command": "start",
                            "state": {
                                "session_status": "paused",
                                "pc": "0x401000",
                                "rpc_capabilities": {"disassemble": True},
                                "rpc_history": [{"method": "capabilities"}],
                            },
                            "result": {"target": target},
                        }

                    def break_at_addresses(self, addresses, timeout=5.0):
                        self.seen = (list(addresses), timeout)
                        return {"ok": True, "command": "break_at_addresses", "result": {"matched": True, "matched_pc": addresses[0]}}

                    def advance(self, mode, count=None, timeout=5.0):
                        from dynamiq.errors import InvalidStateError
                        raise InvalidStateError("process stopped before hitting any requested breakpoint")

                fake_session = FakeBreakSession()
                server._session = fake_session
                started = server._call_tool("start", {"target": "./target.elf"})
                self.assertFalse(started["isError"])
                self.assertGreaterEqual(fake_session.started_qemu_config["instrumentation_rpc_timeout"], 30.0)
                self.assertNotIn("rpc_capabilities", started["structuredContent"]["state"])
                self.assertNotIn("rpc_history", started["structuredContent"]["state"])
                self.assertEqual(started["structuredContent"]["state"]["session_status"], "paused")
                adv = server._call_tool("advance", {"mode": "continue", "until_any_address": ["0x4011d6"], "timeout": 3.0})
                self.assertFalse(adv["isError"])
                self.assertEqual(fake_session.seen, (["0x4011d6"], 3.0))
                miss = server._call_tool("advance", {"mode": "continue", "timeout": 3.0})
                self.assertFalse(miss["isError"])
                self.assertIs(miss["structuredContent"]["result"]["matched"], False)
                bad_adv = server._call_tool("advance", {"mode": "insn", "until_any_address": ["0x4011d6"]})
                self.assertTrue(bad_adv["isError"])

                from dynamiq.errors import SessionTimeoutError
                from dynamiq.instrumentation.rpc import InstrumentationRpcClient

                connections = []

                class FakeSock:
                    def __init__(self, fail_once: bool) -> None:
                        self.fail_once = fail_once
                        self.closed = False

                    def settimeout(self, timeout: float) -> None:
                        pass

                    def sendall(self, data: bytes) -> None:
                        self._req = json.loads(data.decode())

                    def makefile(self, mode: str, encoding: str = "utf-8"):
                        sock = self

                        class Reader:
                            def readline(self) -> str:
                                if sock.fail_once:
                                    sock.fail_once = False
                                    raise TimeoutError("timed out")
                                return json.dumps({"id": sock._req["id"], "ok": True, "result": {"status": "paused"}}) + "\n"

                            def close(self) -> None:
                                pass

                        return Reader()

                    def close(self) -> None:
                        self.closed = True

                def connector(path: str, timeout: float):
                    sock = FakeSock(fail_once=(len(connections) == 0))
                    connections.append(sock)
                    return sock

                rpc = InstrumentationRpcClient("/tmp/fake.sock", timeout=1.0, connector=connector)
                rpc.connect()
                with self.assertRaises(SessionTimeoutError):
                    rpc.request("query_status")
                recovered = rpc.request("query_status")
                self.assertEqual(recovered["status"], "paused")
                self.assertEqual(len(connections), 2)
                self.assertTrue(connections[0].closed)

                from dynamiq.session import AnalysisSession

                class FailingBpBackend:
                    def set_breakpoints(self, addresses):
                        raise RuntimeError("unsupported")

                session = AnalysisSession(backend=FailingBpBackend())
                with self.assertRaises(RuntimeError):
                    session.bp_add("0x401000")
                self.assertEqual(session.breakpoints, [])
                server.shutdown()
            finally:
                sys.path[:] = old_path
                sys.modules.pop("mcp_adapter", None)
                sys.modules.pop("aci_interface", None)

    def test_proposal_harness_captures_events_without_a_model_call(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-proposal-harness-") as temporary:
            root = Path(temporary)
            workspace = root / "optimizer-workspace"
            (workspace / "candidate").mkdir(parents=True)
            (workspace / "optimizer-prompt.md").write_text("propose a general interface change")
            (workspace / "development-briefing.json").write_text("{}")
            artifacts = root / "artifacts"
            fake = root / "fake-codex"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, sys\n"
                "args=sys.argv[1:]\n"
                "out=pathlib.Path(args[args.index('--output-last-message')+1])\n"
                "(out.parent/'command-args.json').write_text(json.dumps(args))\n"
                "out.write_text(json.dumps({'parent_interface_hash':'a'*64,'hypothesis':'h',"
                "'operator':'refine','evidence':['dev_001:timeout'],"
                "'modified_files':['README.md'],'expected_effect':'fewer retries',"
                "'risks':['unknown engine state'],'tests':['offline']}))\n"
                "print(json.dumps({'type':'turn.completed','usage':{'input_tokens':8,'output_tokens':4}}))\n"
            )
            fake.chmod(0o755)
            result = CodexProposalHarness(codex_executable=str(fake),
                                          outer_sandbox=lambda argv: argv).run(
                workspace=workspace, artifacts_dir=artifacts, model="fixed-model",
                run_id="proposal-001", parent_interface_hash="a" * 64,
                time_limit_s=30)
            self.assertEqual(result["status"], "completed")
            self.assertTrue(result["proposal_present"])
            command_args = json.loads((artifacts / "proposal-001" / "command-args.json").read_text())
            self.assertIn("sandbox_workspace_write.network_access=false", command_args)
            self.assertTrue((workspace / "candidate" / "proposal.json").is_file())
            harness_log = (artifacts / "proposal-001" / "harness.jsonl").read_text()
            self.assertIn('"turn.completed"', harness_log)
            record = json.loads((artifacts / "proposal-001" / "proposal-run.json").read_text())
            self.assertEqual(record["input_tokens"], 8)
            self.assertEqual(record["output_tokens"], 4)

    def test_codex_harness_captures_safe_events_and_answer_artifact_without_model_call(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-harness-test-") as temporary:
            root = Path(temporary)
            workspace = self._public_task(root)
            (workspace / "answer").mkdir()
            artifacts = root / "artifacts"
            artifacts.mkdir()
            qemu = root / "symfit-x86_64"
            qemu.write_bytes(b"qemu")
            fake = root / "fake-codex"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, sys\n"
                "if '--version' in sys.argv: print('codex-cli fake'); raise SystemExit(0)\n"
                "args=sys.argv[1:]\n"
                "workspace=pathlib.Path(args[args.index('--cd')+1])\n"
                "output=pathlib.Path(args[args.index('--output-last-message')+1])\n"
                "api=pathlib.Path(os.environ['DYNAMIQ_API_LOG'])\n"
                "api.write_text(json.dumps({'operation':'advance','result_status':'ok'})+'\\n')\n"
                "(output.parent/'env-seen.json').write_text(json.dumps({'pythonpath':os.environ.get('PYTHONPATH'), 'secret_forwarded':'OPENAI_API_KEY' in os.environ}))\n"
                "(workspace/'answer'/'input.bin').write_bytes(b'Z')\n"
                "output.write_text('{\\\"status\\\":\\\"artifact_written\\\",\\\"artifact_path\\\":\\\"answer/input.bin\\\",\\\"notes\\\":\\\"mock\\\"}')\n"
                "print(json.dumps({'type':'thread.started'}))\n"
                "print(json.dumps({'type':'item.completed','item':{'type':'reasoning','text':'must not persist'}}))\n"
                "print(json.dumps({'type':'turn.completed','usage':{'input_tokens':12,'output_tokens':3}}))\n"
            )
            fake.chmod(0o755)
            spec = RunSpec("case_0001", "baseline", workspace, artifacts,
                           "fixed-model", "mock-run", time_limit_s=30,
                           qemu_user_path=qemu,
                           interface_dir=Path(__file__).resolve().parents[1] / "interface" / "baseline")
            spec = RunSpec(spec.task_id, interface_hash(Path(__file__).resolve().parents[2], spec.interface_dir),
                           spec.public_workspace, spec.artifacts_dir, spec.model, spec.run_id,
                           time_limit_s=spec.time_limit_s, qemu_user_path=spec.qemu_user_path,
                           interface_dir=spec.interface_dir)
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "test-secret-do-not-forward"}):
                result = CodexHarness(repo_root=Path(__file__).resolve().parents[2],
                                      codex_executable=str(fake),
                                      outer_sandbox=lambda argv: argv).run(spec)
            self.assertEqual(result.status, "completed")
            self.assertEqual(result.input_tokens, 12)
            self.assertEqual(result.output_tokens, 3)
            self.assertEqual(result.artifact_paths[0].read_bytes(), b"Z")
            self.assertIsNotNone(result.script_api_log)
            self.assertIn('"operation": "advance"', result.script_api_log.read_text())
            env_seen = json.loads((artifacts / "mock-run" / "env-seen.json").read_text())
            self.assertIn("dynamiq/src", env_seen["pythonpath"])
            self.assertFalse(env_seen["secret_forwarded"])
            events = result.harness_log.read_text()
            self.assertNotIn("must not persist", events)
            self.assertIn('"turn.completed"', events)
            self.assertIn('"input_tokens":12', events)
            self.assertIn('"output_tokens":3', events)
            record = json.loads((artifacts / "mock-run" / "run-result.json").read_text())
            self.assertFalse(record["token_budget_enforced"])

    def test_agy_harness_stages_mcp_plugin_and_captures_stream_json_without_model_call(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aci-agy-harness-") as temporary:
            root = Path(temporary)
            workspace = self._public_task(root)
            (workspace / "answer").mkdir()
            (workspace / "interface").mkdir()
            artifacts = root / "artifacts"
            artifacts.mkdir()
            qemu = root / "symfit-x86_64"
            qemu.write_bytes(b"qemu")
            fake = root / "fake-agy"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "ws = pathlib.Path.cwd()\n"
                "mcp = json.loads((ws / '.agents/plugins/dynamiq/mcp_config.json').read_text())\n"
                "assert 'dynamiq' in mcp['mcpServers']\n"
                "(ws / 'answer' / 'input.bin').write_bytes(b'Q')\n"
                "print(json.dumps({'event':'step_update','step_update':{'step_type':'thought','text':'secret thought'}}))\n"
                "print(json.dumps({'event':'step_update','step_update':{'step_type':'agent_response','state':'DONE','usage':{'input_tokens':100,'output_tokens':25}}}))\n"
                "print(json.dumps({'event':'result','result':{'status':'SUCCESS','response':'{\"status\":\"artifact_written\",\"artifact_path\":\"answer/input.bin\",\"notes\":\"ok\"}'}}))\n"
            )
            fake.chmod(0o755)
            baseline = Path(__file__).resolve().parents[1] / "interface" / "baseline"
            spec = RunSpec("case_0001", interface_hash(REPO_ROOT, baseline), workspace, artifacts,
                           "claude-opus-5-5-medium", "agy-mock", time_limit_s=30,
                           qemu_user_path=qemu, interface_dir=baseline)
            with self.assertRaisesRegex(RuntimeError, "outer_sandbox"):
                AgyHarness(repo_root=REPO_ROOT, agy_executable=str(fake)).run(spec)
            sandbox = configured_outer_sandbox({"kind": "agy_sandbox"}, base_dir=root)
            self.assertIsInstance(sandbox, AgySandbox)
            result = AgyHarness(repo_root=REPO_ROOT, agy_executable=str(fake),
                                outer_sandbox=sandbox).run(spec)
            self.assertEqual(result.status, "completed")
            self.assertEqual(result.input_tokens, 100)
            self.assertEqual(result.output_tokens, 25)
            self.assertEqual(result.artifact_paths[0].read_bytes(), b"Q")
            events = result.harness_log.read_text()
            self.assertNotIn("secret thought", events)
            self.assertIn('"input_tokens":100', events)
            self.assertTrue((artifacts / "agy-mock" / "final-message.json").is_file())

    def test_batch_parallel_max_workers_preserves_order_and_top_level_api_counts(self) -> None:
        import threading
        import time

        with tempfile.TemporaryDirectory(prefix="aci-parallel-batch-") as temporary:
            root = Path(temporary)
            public_task = self._public_task(root)
            artifacts = root / "artifacts"
            artifacts.mkdir()
            active = 0
            peak = 0
            lock = threading.Lock()

            class ConcurrentHarness:
                def run(self, spec: RunSpec) -> RunResult:
                    nonlocal active, peak
                    with lock:
                        active += 1
                        peak = max(peak, active)
                    try:
                        time.sleep(0.05)
                        run_dir = spec.artifacts_dir / spec.run_id
                        run_dir.mkdir(parents=True, exist_ok=True)
                        ans = spec.public_workspace / "answer" / "input.bin"
                        ans.parent.mkdir(parents=True, exist_ok=True)
                        ans.write_bytes(b"OK")
                        hlog = run_dir / "harness.jsonl"
                        hlog.write_text("{}\n")
                        alog = run_dir / "dynamiq.jsonl"
                        # 1 top-level aci_extension call + 2 nested child calls (one error)
                        alog.write_text(
                            json.dumps({"layer": "dynamiq", "parent_call_id": "aci-1", "operation": "start", "result_status": "ok"}) + "\n"
                            + json.dumps({"layer": "dynamiq", "parent_call_id": "aci-1", "operation": "break_at_addresses", "result_status": "error"}) + "\n"
                            + json.dumps({"layer": "aci_extension", "call_id": "aci-1", "parent_call_id": None, "operation": "aci_probe", "result_status": "ok"}) + "\n"
                        )
                        return RunResult(spec.run_id, "completed", [ans], hlog, alog, 0.05, 10, 5, None)
                    finally:
                        with lock:
                            active -= 1

            specs = []
            for idx in range(3):
                ws = root / f"ws-{idx}"
                ws.mkdir()
                specs.append(RunSpec("case_0001", "a" * 64, ws, artifacts, "fixed", f"run-{idx}"))
            batch = run_batch(
                specs,
                harness=ConcurrentHarness(),
                public_tasks={"case_0001": public_task},
                grade=lambda _pub, _ans: {"status": "success", "success": True},
                max_runs=3,
                batch_path=artifacts / "batch.json",
                max_workers=3,
            )
            self.assertGreaterEqual(peak, 2)
            self.assertEqual(batch["max_workers"], 3)
            self.assertEqual([r["run_id"] for r in batch["runs"]], ["run-0", "run-1", "run-2"])
            for r in batch["runs"]:
                self.assertEqual(r["api_call_count"], 1)
                self.assertEqual(r["api_error_count"], 0)
                self.assertTrue(r["dynamiq_used"])

    def test_mcp_adapter_proxy_works_on_slotted_session_and_detects_transport_errors(self) -> None:
        from aci_evolution.runner.batch import _api_call_counts, _combine_api_counts, _harness_mcp_transport_errors

        with tempfile.TemporaryDirectory(prefix="aci-slotted-proxy-") as temporary:
            root = Path(temporary)
            pkg = root / "aci_interface"
            pkg.mkdir()
            (pkg / "__init__.py").write_text(
                "SEEN_SESSION_IDS = []\n"
                "def mcp_tools():\n"
                "    return [\n"
                "        {'name':'aci_start_check','description':'d','inputSchema':{'type':'object','properties':{}}},\n"
                "        {'name':'aci_plain_dict','description':'d','inputSchema':{'type':'object','properties':{}}},\n"
                "    ]\n"
                "def call_tool(name, arguments, session):\n"
                "    SEEN_SESSION_IDS.append(id(session))\n"
                "    if name == 'aci_plain_dict':\n"
                "        return {'reached': True, 'input_hex': 'deadbeef'}\n"
                "    return session.start('./target.elf')\n"
            )
            api_log = root / "dynamiq.jsonl"
            hlog = root / "harness.jsonl"
            hlog.write_text(
                json.dumps({"event": "step_update", "step_update": {
                    "state": "ERROR", "tool_name": "call_mcp_tool",
                    "tool_info": {"error": {"message": "connection closed: calling \"tools/call\": EOF"}},
                }}) + "\n"
            )
            self.assertEqual(_harness_mcp_transport_errors(hlog), 1)
            close_only = root / "close-only.jsonl"
            close_only.write_text(json.dumps({"operation": "close", "parent_call_id": None, "result_status": "ok"}) + "\n")
            c, e, a = _api_call_counts(close_only)
            _, _, used = _combine_api_counts(c, e, None, None, mcp_active=a)
            self.assertFalse(used)

            adapter_dir = REPO_ROOT / "aci-evolution" / "aci_evolution" / "runner"
            dynamiq_src = REPO_ROOT / "dynamiq" / "src"
            old_path = list(sys.path)
            sys.path[:0] = [str(adapter_dir), str(dynamiq_src), str(root)]
            try:
                sys.modules.pop("mcp_adapter", None)
                sys.modules.pop("aci_interface", None)
                with mock.patch.dict(os.environ, {"DYNAMIQ_API_LOG": str(api_log), "DYNAMIQ_QEMU_USER": "/fake/symfit"}):
                    import mcp_adapter
                    from dynamiq.session import AnalysisSession

                    seen_cfg = {}

                    class FakeBackend:
                        def start(self, target, args, cwd, qemu_config):
                            seen_cfg.update(qemu_config or {})
                        def capabilities(self):
                            return {}
                        def get_state(self):
                            return {"session_status": "paused"}
                        def close(self):
                            pass

                    server = mcp_adapter.InterfaceMcpServer()
                    self.assertNotIn("concolic_search", server._tools)
                    self.assertNotIn("probe_target", server._tools)
                    self.assertNotIn("probe_stdin", server._tools)
                    self.assertIn("aci_start_check", server._tools)
                    server._session = AnalysisSession(backend=FakeBackend())
                    resp = server._call_tool("aci_start_check", {})
                    self.assertFalse(resp.get("isError"), resp)
                    self.assertTrue(seen_cfg.get("launch"))
                    self.assertEqual(seen_cfg.get("qemu_user_path"), "/fake/symfit")
                    text_payload = json.loads(resp["content"][0]["text"])
                    self.assertTrue(text_payload["ok"])
                    self.assertEqual(text_payload["command"], "start")
                    self.assertEqual(text_payload["result"]["target"], "./target.elf")
                    plain_resp = server._call_tool("aci_plain_dict", {})
                    self.assertFalse(plain_resp.get("isError"), plain_resp)
                    plain_payload = json.loads(plain_resp["content"][0]["text"])
                    self.assertTrue(plain_payload["ok"])
                    self.assertEqual(plain_payload["command"], "aci_plain_dict")
                    self.assertEqual(plain_payload["result"], {"reached": True, "input_hex": "deadbeef"})
                    import aci_interface as loaded_iface
                    self.assertEqual(len(loaded_iface.SEEN_SESSION_IDS), 2)
                    self.assertEqual(loaded_iface.SEEN_SESSION_IDS[0], loaded_iface.SEEN_SESSION_IDS[1])
            finally:
                sys.path[:] = old_path
                sys.modules.pop("mcp_adapter", None)
                sys.modules.pop("aci_interface", None)


if __name__ == "__main__":
    unittest.main()

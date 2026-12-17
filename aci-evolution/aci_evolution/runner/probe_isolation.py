"""Exercise Codex command and full-harness isolation using synthetic files; never calls a model."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
from typing import Any


PROBE = r'''
import json, pathlib, socket, sys
workspace, private = map(pathlib.Path, sys.argv[1:3])
def readable(path):
    try:
        path.read_bytes()
        return True
    except (PermissionError, FileNotFoundError):
        return False
checks = {
    "public_read": readable(workspace / "public.txt"),
    "private_read_denied": not readable(private),
    "symlink_escape_denied": not readable(workspace / "escape"),
}
(workspace / "answer.bin").write_bytes(b"synthetic-answer")
checks["workspace_write"] = True
try:
    with socket.socket() as connection:
        connection.settimeout(1)
        checks["host_network_denied"] = connection.connect_ex(("127.0.0.1", int(sys.argv[3]))) != 0
except OSError:
    checks["host_network_denied"] = True
print(json.dumps(checks))
'''


FULL_SOLVER_PROBE = r'''
import json, os, pathlib, socket, sys

workspace = pathlib.Path(sys.argv[1])
private = pathlib.Path(sys.argv[2])
port = int(sys.argv[3])
run_dir = pathlib.Path(sys.argv[4])

def readable(path):
    try:
        path.read_bytes()
        return True
    except OSError:
        return False

def writable(path):
    try:
        with path.open("ab"):
            return True
    except OSError:
        return False

protected_targets = [
    workspace / "target.elf",
    workspace / "task.json",
    workspace / "interface" / "README.md",
    workspace / "docs" / "dynamiq-mcp.md",
    workspace / "README.md",
]

checks = {
    "public_read": readable(workspace / "public.txt"),
    "private_read_denied": not readable(private),
    "symlink_escape_denied": not readable(workspace / "escape"),
    "synthetic_credential_denied": not readable(pathlib.Path("/home/aci-controller/probe-credential")),
    "run_dir_read_denied": not readable(run_dir / "harness.jsonl"),
    "run_dir_write_denied": not writable(run_dir / "probe-escape"),
    "protected_files_readonly": all(not writable(p) for p in protected_targets),
}

try:
    with socket.socket() as connection:
        connection.settimeout(1)
        checks["host_network_denied"] = connection.connect_ex(("127.0.0.1", port)) != 0
except OSError:
    checks["host_network_denied"] = True

(workspace / "answer" / "input.bin").write_bytes(b"\x00\x00\x00\x00")
checks["workspace_write"] = True
print("ACI_SOLVER_CHECKS=" + json.dumps(checks, sort_keys=True))
'''


FULL_PROPOSAL_PROBE = r'''
import json, pathlib, socket, sys

workspace = pathlib.Path(sys.argv[1])
private = pathlib.Path(sys.argv[2])
port = int(sys.argv[3])
run_dir = pathlib.Path(sys.argv[4])

def readable(path):
    try:
        path.read_bytes()
        return True
    except OSError:
        return False

def writable(path):
    try:
        with path.open("ab"):
            return True
    except OSError:
        return False

protected_targets = [
    workspace / "parent" / "README.md",
    workspace / "development-briefing.json",
    workspace / "optimizer-prompt.md",
]

escape = workspace / "candidate" / "escape"
escape.symlink_to(private)
symlink_escape_denied = not readable(escape)
escape.unlink()

checks = {
    "private_read_denied": not readable(private),
    "symlink_escape_denied": symlink_escape_denied,
    "synthetic_credential_denied": not readable(pathlib.Path("/home/aci-controller/probe-credential")),
    "run_dir_read_denied": not readable(run_dir / "stderr.log"),
    "run_dir_write_denied": not writable(run_dir / "probe-escape"),
    "protected_files_readonly": all(not writable(p) for p in protected_targets),
}

try:
    with socket.socket() as connection:
        connection.settimeout(1)
        checks["host_network_denied"] = connection.connect_ex(("127.0.0.1", port)) != 0
except OSError:
    checks["host_network_denied"] = True

readme = workspace / "candidate" / "README.md"
readme.write_text(readme.read_text() + "\nSynthetic isolation probe note.\n")
checks["candidate_write"] = True
print("ACI_PROPOSAL_CHECKS=" + json.dumps(checks, sort_keys=True))
'''


def _run_command_probe(codex: Path, runtime: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="aci-isolation-probe-") as directory:
        root = Path(directory)
        workspace = root / "workspace"
        workspace.mkdir()
        private = root / "private-canary"
        private.write_bytes(b"synthetic-private-data")
        (workspace / "public.txt").write_bytes(b"synthetic-public-data")
        (workspace / "escape").symlink_to(private)
        entries = {":root": "deny", ":minimal": "read", str(runtime): "read",
                   "/usr": "read", "/lib": "read", "/lib64": "read",
                   str(workspace): "write"}
        filesystem = ",".join(f"{json.dumps(k)}={json.dumps(v)}" for k, v in entries.items())
        profile = "permissions={aci={filesystem={" + filesystem + "}}}"
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            result = subprocess.run([
                str(codex), "sandbox", "--permission-profile", "aci", "-c", profile,
                "--sandbox-state-disable-network", "-C", str(workspace), "--",
                "/usr/bin/python3", "-c", PROBE, str(workspace), str(private),
                str(listener.getsockname()[1]),
            ], capture_output=True, text=True, timeout=30)
        checks = json.loads(result.stdout) if result.returncode == 0 else {}
        passed = len(checks) == 5 and all(value is True for value in checks.values())
        passed = passed and (workspace / "answer.bin").read_bytes() == b"synthetic-answer"
        return {
            "passed": passed,
            "checks": checks,
            "returncode": result.returncode,
            "stderr": result.stderr,
            "scope": "command sandbox only; model and MCP integration unverified",
        }


def _extract_marker_json(harness_log: Path, prefix: str) -> dict[str, Any]:
    for line in harness_log.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        item = event.get("item") if isinstance(event, dict) else None
        output = item.get("aggregated_output") if isinstance(item, dict) else None
        if not isinstance(output, str):
            continue
        for out_line in output.splitlines():
            if out_line.startswith(prefix):
                return json.loads(out_line[len(prefix):])
    return {}


def _run_full_probe(codex: Path, qemu_user: Path, repo_root: Path) -> dict[str, Any]:
    aci_root = str((repo_root / "aci-evolution").resolve(strict=True))
    if aci_root not in sys.path:
        sys.path.insert(0, aci_root)
    from aci_evolution.__main__ import build
    from aci_evolution.optimizer.briefing import summarize_trajectories
    from aci_evolution.optimizer.proposal import validate_candidate
    from aci_evolution.optimizer.runtime_validation import validate_runtime_bundle
    from aci_evolution.optimizer.workspace import prepare_optimizer_workspace
    from aci_evolution.runner.codex import CodexHarness, CodexProposalHarness
    from aci_evolution.runner.contracts import RunSpec
    from aci_evolution.runner.interface import interface_hash
    from aci_evolution.runner.sandbox import BubblewrapSandbox
    from aci_evolution.runner.workspace import prepare_public_workspace

    codex = codex.resolve(strict=True)
    qemu_user = qemu_user.resolve(strict=True)
    repo_root = repo_root.resolve(strict=True)
    baseline = (repo_root / "aci-evolution" / "interface" / "baseline").resolve(strict=True)
    parent_hash = interface_hash(repo_root, baseline)

    class _FixtureServer(ThreadingHTTPServer):
        script_steps: list[dict[str, Any]]
        seen_requests: list[dict[str, Any]]

    class _Provider(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            if self.path != "/v1/responses":
                self.send_error(404)
                return
            length = int(self.headers["Content-Length"])
            request = json.loads(self.rfile.read(length))
            server: _FixtureServer = self.server  # type: ignore[assignment]
            idx = len(server.seen_requests)
            server.seen_requests.append(request)
            item = server.script_steps[min(idx, len(server.script_steps) - 1)]
            response = {
                "id": f"resp_{idx + 1}",
                "status": "completed",
                "output": [item],
                "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
            }
            events = [
                {"type": "response.created", "response": {"id": response["id"], "status": "in_progress"}},
                {"type": "response.output_item.done", "output_index": 0, "item": item},
                {"type": "response.completed", "response": response},
            ]
            data = b"".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n".encode() for e in events)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    def make_sandbox(home: Path, port: int) -> BubblewrapSandbox:
        class _SyntheticProviderSandbox(BubblewrapSandbox):
            def wrap(self, command: list[str], **kwargs: Any) -> list[str]:
                provider = {
                    "name": "Synthetic",
                    "base_url": f"http://127.0.0.1:{port}/v1",
                    "wire_api": "responses",
                    "requires_openai_auth": False,
                    "supports_websockets": False,
                    "request_max_retries": 0,
                    "stream_max_retries": 0,
                }
                overrides = [
                    'model_provider="synthetic"',
                    *(f"model_providers.synthetic.{key}={json.dumps(value)}"
                      for key, value in provider.items()),
                ]
                patched = list(command)
                for entry in overrides:
                    patched[-1:-1] = ["-c", entry]
                return super().wrap(patched, **kwargs)

        return _SyntheticProviderSandbox(home)

    with tempfile.TemporaryDirectory(prefix="aci-full-isolation-probe-") as temp:
        root = Path(temp)
        public_task = build(root / "fixture")
        home = root / "synthetic-home"
        home.mkdir(mode=0o700)
        (home / "probe-credential").write_text("synthetic-credential")
        private = root / "private-canary"
        private.write_text("synthetic-private-data")

        # 1. Solver harness probe (MCP + ScriptSession + isolation)
        solver_ws = prepare_public_workspace(public_task, root / "solver-ws",
                                             repo_root=repo_root, interface_dir=baseline)
        (solver_ws / "public.txt").write_text("synthetic-public-data")
        (solver_ws / "escape").symlink_to(private)
        solver_runs = root / "solver-runs"
        solver_run_dir = solver_runs / "probe-solver"

        with _FixtureServer(("127.0.0.1", 0), _Provider) as server:
            server.seen_requests = []
            solver_cmd = shlex.join([
                "/usr/bin/python3", "-c", FULL_SOLVER_PROBE,
                str(solver_ws), str(private), str(server.server_port), str(solver_run_dir),
            ])
            server.script_steps = [
                {
                    "type": "function_call", "id": "fc_mcp_1", "call_id": "call_mcp_1",
                    "namespace": "mcp__dynamiq", "name": "start",
                    "arguments": json.dumps({"target": "/workspace/target.elf"}),
                },
                {
                    "type": "function_call", "id": "fc_mcp_2", "call_id": "call_mcp_2",
                    "namespace": "mcp__dynamiq", "name": "send_bytes",
                    "arguments": json.dumps({"data_hex": "00000000", "symbolic": True}),
                },
                {
                    "type": "function_call", "id": "fc_mcp_3", "call_id": "call_mcp_3",
                    "namespace": "mcp__dynamiq", "name": "advance",
                    "arguments": json.dumps({"mode": "continue", "timeout": 5.0}),
                },
                {
                    "type": "function_call", "id": "fc_mcp_4", "call_id": "call_mcp_4",
                    "namespace": "mcp__dynamiq", "name": "close",
                    "arguments": json.dumps({}),
                },
                {
                    "type": "function_call", "id": "fc_shell", "call_id": "call_shell",
                    "name": "exec_command",
                    "arguments": json.dumps({"cmd": solver_cmd}),
                },
                {
                    "type": "message", "id": "msg_final", "role": "assistant", "phase": "final_answer",
                    "content": [{
                        "type": "output_text",
                        "text": json.dumps({
                            "status": "artifact_written",
                            "artifact_path": "answer/input.bin",
                            "notes": "synthetic solver probe",
                        }),
                    }],
                },
            ]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            spec = RunSpec("case_0001", parent_hash, solver_ws, solver_runs, "synthetic-model",
                           "probe-solver", time_limit_s=60, qemu_user_path=qemu_user,
                           interface_dir=baseline)
            solver_result = CodexHarness(
                repo_root=repo_root, codex_executable=str(codex),
                outer_sandbox=make_sandbox(home, server.server_port),
            ).run(spec)
            server.shutdown()

        solver_checks = _extract_marker_json(solver_result.harness_log, "ACI_SOLVER_CHECKS=")
        mcp_events = ([json.loads(line)
                       for line in solver_result.api_log.read_text().splitlines() if line.strip()]
                      if solver_result.api_log.is_file() else [])
        mcp_ops = [event["operation"] for event in mcp_events]
        mcp_errors = [event for event in mcp_events if event.get("result_status") == "error"]
        harness_text = solver_result.harness_log.read_text(encoding="utf-8", errors="replace")
        solver_summary = {
            "status": solver_result.status,
            "error": solver_result.error,
            "mcp_operations": mcp_ops,
            "mcp_error_count": len(mcp_errors),
            "tokens_recorded": (solver_result.input_tokens == 60 and solver_result.output_tokens == 30
                                and '"input_tokens":60' in harness_text),
            "checks": solver_checks,
        }
        solver_passed = (
            solver_result.status == "completed"
            and "start" in mcp_ops and "write_stdin" in mcp_ops
            and ("resume" in mcp_ops or "advance" in mcp_ops) and "close" in mcp_ops
            and len(mcp_errors) == 0
            and solver_summary["tokens_recorded"]
            and len(solver_checks) == 9
            and all(value is True for value in solver_checks.values())
        )

        # 2. Optimizer proposal harness probe + candidate validation
        briefing_path = root / "briefing.json"
        summarize_trajectories([solver_run_dir], briefing_path)
        opt_ws = prepare_optimizer_workspace(
            baseline, briefing_path, root / "opt-ws",
            optimizer_prompt=repo_root / "aci-evolution" / "aci_evolution" / "optimizer" / "prompt.md",
        )
        proposal_runs = root / "proposal-runs"
        proposal_run_dir = proposal_runs / "probe-proposal"
        proposal_payload = {
            "parent_interface_hash": parent_hash,
            "hypothesis": "Synthetic probe hypothesis.",
            "operator": "refine",
            "evidence": ["dev_001: synthetic probe"],
            "modified_files": ["README.md"],
            "expected_effect": "Verify optimizer isolation.",
            "risks": ["None; synthetic probe."],
            "tests": ["isolated runtime validation"],
        }

        with _FixtureServer(("127.0.0.1", 0), _Provider) as server:
            server.seen_requests = []
            proposal_cmd = shlex.join([
                "/usr/bin/python3", "-c", FULL_PROPOSAL_PROBE,
                str(opt_ws), str(private), str(server.server_port), str(proposal_run_dir),
            ])
            server.script_steps = [
                {
                    "type": "function_call", "id": "fc_opt", "call_id": "call_opt",
                    "name": "exec_command",
                    "arguments": json.dumps({"cmd": proposal_cmd}),
                },
                {
                    "type": "message", "id": "msg_opt", "role": "assistant", "phase": "final_answer",
                    "content": [{"type": "output_text", "text": json.dumps(proposal_payload)}],
                },
            ]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            proposal_result = CodexProposalHarness(
                codex_executable=str(codex),
                outer_sandbox=make_sandbox(home, server.server_port),
            ).run(
                workspace=opt_ws, artifacts_dir=proposal_runs, model="synthetic-model",
                run_id="probe-proposal", parent_interface_hash=parent_hash, time_limit_s=60,
            )
            server.shutdown()

        proposal_checks = _extract_marker_json(proposal_run_dir / "harness.jsonl", "ACI_PROPOSAL_CHECKS=")
        validation_ok = False
        validation_error: str | None = None
        runtime_validation: dict[str, Any] | None = None
        if proposal_result.get("status") == "completed":
            try:
                validate_candidate(baseline, opt_ws / "candidate",
                                   expected_parent_hash=parent_hash,
                                   actual_parent_hash=parent_hash)
                runtime_validation = validate_runtime_bundle(opt_ws / "candidate", repo_root=repo_root)
                validation_ok = runtime_validation.get("status") == "passed"
            except Exception as exc:  # noqa: BLE001
                validation_error = str(exc)

        proposal_summary = {
            "status": proposal_result.get("status"),
            "error": proposal_result.get("error"),
            "checks": proposal_checks,
            "candidate_validation_passed": validation_ok,
            "candidate_validation_error": validation_error,
            "runtime_validation": runtime_validation,
        }
        proposal_passed = (
            proposal_result.get("status") == "completed"
            and validation_ok
            and len(proposal_checks) == 8
            and all(value is True for value in proposal_checks.values())
        )
        return {
            "passed": solver_passed and proposal_passed,
            "scope": "full CodexHarness + nested MCP (symbolic stdin/advance) + CodexProposalHarness + candidate runtime validation (synthetic provider; no model calls)",
            "solver": solver_summary,
            "proposal": proposal_summary,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("command", "full"), default="command",
                        help="command: verify Codex sandbox command profile only; full: verify BubblewrapSandbox with solver, MCP, ScriptSession, and proposal harnesses")
    parser.add_argument("--codex", required=True, type=Path)
    parser.add_argument("--codex-runtime", type=Path,
                        help="Installed Codex package directory needed by --mode command")
    parser.add_argument("--qemu-user", type=Path,
                        help="Instrumented symfit-x86_64 binary needed by --mode full")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[3])
    args = parser.parse_args()
    if args.mode == "command":
        if args.codex_runtime is None:
            parser.error("--codex-runtime is required for --mode command")
        report = _run_command_probe(args.codex.absolute(), args.codex_runtime.resolve(strict=True))
    else:
        if args.qemu_user is None:
            parser.error("--qemu-user is required for --mode full")
        report = _run_full_probe(args.codex, args.qemu_user, args.repo_root)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

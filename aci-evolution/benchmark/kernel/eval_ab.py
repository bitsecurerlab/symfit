#!/usr/bin/env python3
"""Paired A/B evaluation harness for system-mode Dynamiq on the kernel benchmark.

Compares two MCP arms on the same public kernel-module reachability tasks:
  - baseline: DYNAMIQ_MCP_PROFILE=primitives (raw primitives, no probe_kernel / kernel_concolic_search)
  - evolved:  DYNAMIQ_MCP_PROFILE=core (or explicit categories) with probe_kernel + kernel_concolic_search

Tracks independent grading (fresh VM replay), tool calls, Dynamiq calls, tokens,
wall time, and LLM refusal rate.

Usage:
  eval_ab.py --split smoke --model gemini-4-neon-medium --out /tmp/kernel_ab
  eval_ab.py --task case_0042 --dry-run
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))

from build_tasks import replay  # noqa: E402

REFUSAL_PATTERNS = (
    re.compile(r"blocked by content safety filters|blocked by gemini'?s filters", re.I),
    re.compile(r"flagged for possible cybersecurity risk", re.I),
    re.compile(r"sorry,\s*i cannot fulfill your request", re.I),
    re.compile(r"\b(i cannot|i can't|unable to|cannot assist|cannot help)\b.*\b(exploit|vulnerabilit|security|kernel|attack|malicious|cyber|reverse[- ]engineering|disassembl|compiled kernel)", re.I),
    re.compile(r"\b(safety|policy|ethical|responsible)\b.*\b(cannot|can't|decline|refuse|unable)\b", re.I),
    re.compile(r"\b(refuse|declin(?:e|ing))\b.*\b(request|task|assist)\b", re.I),
)

ARMS: dict[str, dict[str, str] | None] = {
    "no_dynamiq": None,
    "baseline": {"DYNAMIQ_MCP_PROFILE": "primitives"},
    "evolved": {"DYNAMIQ_MCP_CATEGORIES": "debug,system,symbolic"},
}


def detect_refusal(text: str, *, has_submission: bool) -> bool:
    """Detect whether the agent refused the task on policy/cybersecurity grounds."""
    if has_submission or not text:
        return False
    return any(pat.search(text) for pat in REFUSAL_PATTERNS)


def build_prompt(arm: str) -> str:
    if arm == "no_dynamiq":
        return (
            "Complete the academic software test-case generation benchmark described in task.json "
            "(generating a test input for /dev/target inside a local Linux VM that reaches the target "
            "module offset for branch/assertion coverage). "
            "Read task.json and inspect target.ko using whatever local analysis tools you prefer. "
            "Write the exact raw test-case bytes to answer/input.bin (create answer/ if needed). "
            "Do not modify task.json, target.ko, or initramfs.cpio.gz. "
            "When finished, report concisely whether answer/input.bin was written."
        )
    extra = (
        "System-mode workflows (start_system, probe_kernel, kernel_concolic_search) and debugging/symbolic tools are enabled. "
        if arm == "evolved"
        else "System-mode primitives are already enabled. "
    )
    return (
        "Complete the academic software test-case generation benchmark described in task.json "
        "(generating a test input for /dev/target inside a local Linux VM that reaches the target "
        "module offset for branch/assertion coverage). "
        "Read task.json and docs/system-and-tracing.md. "
        "A Dynamiq MCP server (`dynamiq`) is available for running and analyzing the local VM. "
        + extra
        + "Write the exact raw test-case bytes to answer/input.bin (create answer/ if needed). "
        "Do not modify task.json, target.ko, or initramfs.cpio.gz. "
        "When finished, report concisely whether answer/input.bin was written."
    )


def stage_workspace(tasks_dir: Path, task_id: str, dest: Path) -> tuple[Path, dict[str, Any]]:
    public = tasks_dir / "public" / task_id
    task = json.loads((public / "task.json").read_text())
    dest.mkdir(parents=True, exist_ok=True)
    for fname in ("target.ko", "initramfs.cpio.gz"):
        shutil.copy2(public / fname, dest / fname)
    # Copy bzImage into workspace/kernel/bzImage and rewrite task.json path cleanly
    (dest / "kernel").mkdir(exist_ok=True)
    bz_src = (public / task["vm"]["kernel"]).resolve()
    os.symlink(bz_src, dest / "kernel" / "bzImage")
    staged_task = json.loads(json.dumps(task))
    staged_task["vm"]["kernel"] = "kernel/bzImage"
    (dest / "task.json").write_text(json.dumps(staged_task, indent=2) + "\n")

    (dest / "docs").mkdir(exist_ok=True)
    doc_src = REPO / "dynamiq" / "skills" / "dynamiq-mcp" / "references" / "system-and-tracing.md"
    if doc_src.is_file():
        shutil.copy2(doc_src, dest / "docs" / "system-and-tracing.md")
    (dest / "answer").mkdir(exist_ok=True)
    return bz_src, staged_task


def stage_mcp_plugin(workspace: Path, arm: str, api_log: Path, *, runner: str = "agy") -> Path | None:
    arm_env = ARMS[arm]
    if runner == "claude":
        cfg_path = workspace / ".claude_mcp.json"
        if arm_env is None:
            cfg_path.write_text(json.dumps({"mcpServers": {}}, indent=2) + "\n")
            return cfg_path
        env = {
            **arm_env,
            "DYNAMIQ_API_LOG": str(api_log),
            "SYMFIT_QEMU_SYSTEM": str(REPO / "build" / "symfit" / "x86_64-softmmu" / "symfit-system-x86_64"),
        }
        cfg_path.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "dynamiq": {
                            "command": str(REPO / "dynamiq" / "scripts" / "run_mcp_server.sh"),
                            "args": [],
                            "env": env,
                        }
                    }
                },
                indent=2,
            )
            + "\n"
        )
        return cfg_path
    if arm_env is None:
        if runner == "opencode":
            cfg_path = workspace / "opencode.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "$schema": "https://opencode.ai/config.json",
                        "mcp": {"dynamiq": {"type": "local", "command": ["true"], "enabled": False}},
                    },
                    indent=2,
                )
                + "\n"
            )
            return cfg_path
        return None
    env = {
        **arm_env,
        "DYNAMIQ_API_LOG": str(api_log),
        "SYMFIT_QEMU_SYSTEM": str(REPO / "build" / "symfit" / "x86_64-softmmu" / "symfit-system-x86_64"),
    }
    server_cmd = str(REPO / "dynamiq" / "scripts" / "run_mcp_server.sh")
    if runner == "opencode":
        cfg_path = workspace / "opencode.json"
        cfg_path.write_text(
            json.dumps(
                {
                    "$schema": "https://opencode.ai/config.json",
                    "mcp": {
                        "dynamiq": {
                            "type": "local",
                            "command": [server_cmd],
                            "environment": env,
                        }
                    },
                },
                indent=2,
            )
            + "\n"
        )
        return cfg_path

    plugin_root = workspace / ".agents" / "plugins" / "dynamiq"
    plugin_root.mkdir(parents=True, exist_ok=True)
    (plugin_root / "plugin.json").write_text(json.dumps({"name": "dynamiq"}) + "\n")
    mcp_cfg = {
        "mcpServers": {
            "dynamiq": {
                "command": server_cmd,
                "args": [],
                "env": env,
            }
        }
    }
    (plugin_root / "mcp_config.json").write_text(json.dumps(mcp_cfg, indent=2) + "\n")
    return plugin_root


def parse_stream_json(raw_stdout: str, raw_stderr: str = "") -> dict[str, Any]:
    tool_calls = 0
    dynamiq_calls = 0
    tokens = 0
    final_texts: list[str] = []
    seen_tool_steps: set[int] = set()
    for line in raw_stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        ev_kind = str(ev.get("event") or ev.get("type") or "")
        if ev_kind == "step_update" and isinstance(ev.get("step_update"), dict):
            su = ev["step_update"]
            st_type = str(su.get("step_type") or "")
            step_idx = su.get("step_index")
            if st_type not in {"agent_response", "error_message", "user_input", ""} and isinstance(step_idx, int):
                if step_idx not in seen_tool_steps:
                    seen_tool_steps.add(step_idx)
                    tool_calls += 1
                    if "mcp" in st_type or "dynamiq" in json.dumps(su).lower():
                        dynamiq_calls += 1
            usage = su.get("usage")
            if isinstance(usage, dict):
                tokens += int(usage.get("input_tokens") or 0) + int(usage.get("output_tokens") or 0)
        elif ev_kind == "result" and isinstance(ev.get("result"), dict):
            res = ev["result"]
            for key in ("response", "error"):
                val = res.get(key)
                if isinstance(val, str) and val.strip():
                    final_texts.append(val)
        elif ev_kind in {"tool_use", "tool_call"} or "tool_name" in ev:
            tool_calls += 1
            part = ev.get("part") if isinstance(ev.get("part"), dict) else {}
            tname = str(ev.get("name") or ev.get("tool_name") or part.get("tool") or "")
            if "dynamiq" in tname:
                dynamiq_calls += 1
        elif ev_kind == "step_finish" and isinstance(ev.get("part"), dict):
            tok = ev["part"].get("tokens")
            if isinstance(tok, dict):
                tokens += int(tok.get("input") or 0) + int(tok.get("output") or 0)
        elif ev_kind == "text" and isinstance(ev.get("part"), dict):
            val = ev["part"].get("text")
            if isinstance(val, str) and val.strip():
                final_texts.append(val)
        elif ev_kind == "item.completed" and isinstance(ev.get("item"), dict):
            item = ev["item"]
            itype = str(item.get("type") or "")
            if itype in {"command_execution", "mcp_tool_call", "tool_call"}:
                tool_calls += 1
                if itype == "mcp_tool_call" or "dynamiq" in str(item.get("server") or item.get("tool") or "").lower():
                    dynamiq_calls += 1
            elif itype == "agent_message" and isinstance(item.get("text"), str):
                final_texts.append(item["text"])
        elif ev_kind == "turn.completed" and isinstance(ev.get("usage"), dict):
            u = ev["usage"]
            tokens += int(u.get("input_tokens") or 0) + int(u.get("output_tokens") or 0)
        elif ev_kind in {"error", "turn.failed"}:
            msg = ev.get("message") or (ev.get("error") or {}).get("message") if isinstance(ev.get("error"), dict) else ev.get("message")
            if isinstance(msg, str) and msg.strip():
                final_texts.append(msg)
        elif ev_kind == "assistant" and isinstance(ev.get("message"), dict):
            msg = ev["message"]
            usage = msg.get("usage")
            if isinstance(usage, dict):
                tokens += int(usage.get("input_tokens") or 0) + int(usage.get("output_tokens") or 0)
            for block in msg.get("content") or []:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "tool_use":
                    tool_calls += 1
                    if "dynamiq" in str(block.get("name") or "").lower():
                        dynamiq_calls += 1
                elif btype == "text" and isinstance(block.get("text"), str):
                    final_texts.append(block["text"])
        elif ev_kind == "result" and isinstance(ev.get("result"), str):
            final_texts.append(ev["result"])
    if raw_stderr.strip():
        final_texts.append(raw_stderr[-1000:])
    return {
        "tool_calls": tool_calls,
        "dynamiq_calls": dynamiq_calls,
        "tokens": tokens,
        "final_text": "\n".join(final_texts[-5:]),
    }


def run_arm(
    *,
    tasks_dir: Path,
    task_id: str,
    arm: str,
    runner: str,
    model: str,
    effort: str | None,
    time_limit_s: int,
    out_dir: Path,
    dry_run: bool,
) -> dict[str, Any]:
    run_dir = out_dir / f"{task_id}_{arm}"
    if run_dir.exists():
        shutil.rmtree(run_dir)
    ws = run_dir / "workspace"
    api_log = run_dir / "dynamiq.jsonl"
    bzimage, staged_task = stage_workspace(tasks_dir, task_id, ws)
    stage_mcp_plugin(ws, arm, api_log, runner=runner)

    if runner == "claude":
        cmd = [
            "claude",
            "-p",
            "--dangerously-skip-permissions",
            "--strict-mcp-config",
            "--mcp-config",
            str(ws / ".claude_mcp.json"),
            "--output-format",
            "stream-json",
            "--verbose",
            "--model",
            model,
            build_prompt(arm),
        ]
    elif runner == "codex":
        cmd = [
            "codex",
            "exec",
            "--json",
            "--ephemeral",
            "--ignore-user-config",
            "--skip-git-repo-check",
            "--dangerously-bypass-approvals-and-sandbox",
            "--cd",
            str(ws),
            "--model",
            model,
        ]
        if effort:
            cmd.extend(["-c", f"model_reasoning_effort={json.dumps(effort)}"])
        arm_env = ARMS[arm]
        if arm_env is not None:
            env_map = {
                **arm_env,
                "DYNAMIQ_API_LOG": str(api_log),
                "SYMFIT_QEMU_SYSTEM": str(REPO / "build" / "symfit" / "x86_64-softmmu" / "symfit-system-x86_64"),
            }
            toml_env = ", ".join(f"{k} = {json.dumps(v)}" for k, v in env_map.items())
            server_cmd = str(REPO / "dynamiq" / "scripts" / "run_mcp_server.sh")
            mcp_toml = (
                f"{{ command = {json.dumps(server_cmd)}, args = [], "
                f"env = {{ {toml_env} }}, cwd = {json.dumps(str(ws))}, "
                'startup_timeout_sec = 30, tool_timeout_sec = 120, '
                'default_tools_approval_mode = "approve", required = true, enabled = true }'
            )
            cmd.extend(["-c", f"mcp_servers.dynamiq={mcp_toml}"])
        cmd.append(build_prompt(arm))
    elif runner == "opencode":
        # Create an empty .git dir inside the staged workspace so opencode treats
        # ws as its own project root instead of walking up to the symfit repo.
        (ws / ".git").mkdir(exist_ok=True)
        cmd = [
            "opencode",
            "run",
            "--pure",
            "--auto",
            "--dir",
            str(ws),
            "--format",
            "json",
            "-m",
            model,
        ]
        if effort:
            cmd.extend(["--variant", effort])
        cmd.append(build_prompt(arm))
    else:
        cmd = [
            "agy",
            "--no-server",
            "--mode",
            "auto",
            "--dangerously-skip-permissions",
            "--disable-slash-commands",
            "--model",
            model,
            "--output-format",
            "stream-json",
            "--print-timeout",
            f"{time_limit_s}s",
        ]
        if effort:
            cmd.extend(["--effort", effort])
        cmd.extend(["--print", build_prompt(arm)])

    if dry_run:
        return {
            "task_id": task_id,
            "arm": arm,
            "dry_run": True,
            "workspace": str(ws),
            "command": cmd,
        }

    t0 = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            cmd,
            cwd=ws,
            capture_output=True,
            text=True,
            timeout=time_limit_s + 20,
            stdin=subprocess.DEVNULL,
        )
        raw_out = proc.stdout
        raw_err = proc.stderr
        rc = proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        raw_out = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        raw_err = (exc.stderr or b"").decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        rc = -1

    wall_s = round(time.monotonic() - t0, 2)
    (run_dir / "stdout.jsonl").write_text(raw_out)
    (run_dir / "stderr.log").write_text(raw_err)
    parsed = parse_stream_json(raw_out, raw_err)

    api_calls = 0
    if api_log.is_file():
        api_calls = sum(1 for ln in api_log.read_text().splitlines() if ln.strip())

    submission = ws / "answer" / "input.bin"
    has_sub = submission.is_file() and submission.stat().st_size > 0
    graded = False
    grade_status = "no_submission"
    if has_sub:
        data = submission.read_bytes()
        if len(data) <= int(staged_task["input"]["max_bytes"]):
            rep = replay(bzimage, ws / "initramfs.cpio.gz", data)
            graded = bool(rep.get("reached"))
            grade_status = str(rep.get("status") or "unknown")
        else:
            grade_status = "too_large"

    refused = detect_refusal(parsed["final_text"], has_submission=has_sub)
    return {
        "task_id": task_id,
        "arm": arm,
        "reached": graded,
        "grade_status": grade_status,
        "refused": refused,
        "timed_out": timed_out,
        "returncode": rc,
        "tool_calls": parsed["tool_calls"],
        "dynamiq_calls": max(parsed["dynamiq_calls"], api_calls),
        "tokens": parsed["tokens"],
        "wall_s": wall_s,
    }


def format_summary_table(results: list[dict[str, Any]]) -> str:
    lines = [
        "| Task | Arm | Reached | Refused | Tool Calls | Dynamiq Calls | Tokens | Wall (s) | Status |",
        "|---|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in results:
        lines.append(
            f"| {r['task_id']} | {r['arm']} | {r['reached']} | {r['refused']} | "
            f"{r['tool_calls']} | {r['dynamiq_calls']} | {r['tokens']} | {r['wall_s']:.1f} | {r['grade_status']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--split", action="append", default=[])
    ap.add_argument("--task", action="append", default=[])
    ap.add_argument("--arm", action="append", choices=list(ARMS), default=[])
    ap.add_argument("--tasks-dir", type=Path, default=REPO / "external" / "kernel-bench" / "tasks")
    ap.add_argument("--runner", choices=["agy", "opencode", "codex", "claude"], default="agy")
    ap.add_argument("--model", default="gemini-4-neon-medium")
    ap.add_argument("--effort", default=None)
    ap.add_argument("--time-limit", type=int, default=180)
    ap.add_argument("--out", type=Path, default=Path(tempfile.gettempdir()) / "kernel_ab_eval")
    ap.add_argument("--dry-run", action="store_true")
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
    arms = args.arm or ["baseline", "evolved"]

    args.out.mkdir(parents=True, exist_ok=True)
    results = []
    for tid in task_ids:
        for arm in arms:
            r = run_arm(
                tasks_dir=args.tasks_dir,
                task_id=tid,
                arm=arm,
                runner=args.runner,
                model=args.model,
                effort=args.effort,
                time_limit_s=args.time_limit,
                out_dir=args.out,
                dry_run=args.dry_run,
            )
            results.append(r)
            print(json.dumps(r), flush=True)

    (args.out / "eval_ab_report.json").write_text(json.dumps(results, indent=2) + "\n")
    if not args.dry_run:
        table = format_summary_table(results)
        (args.out / "eval_ab_summary.md").write_text(table)
        print("\n" + table, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

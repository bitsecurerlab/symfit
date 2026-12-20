---
name: dynamiq-mcp
description: 'Use when driving the Dynamiq MCP server (`dynamiq`) for live binary sessions: concolic reachability (`concolic_search`), single-run probing (`probe_target`), interactive debugging, mid-execution buffer symbolization, and path-constraint solving.'
---

# Dynamiq MCP Skill

Use this skill when operating the `dynamiq` MCP tools for live binary debugging and SymFit concolic analysis.

## Quick Routing

| Task | Start with | Category |
|---|---|---|
| Find bytes reaching `target_addresses` (multi-branch checks, CSP, SSE2 FP, CFG mazes) | `concolic_search` (default `cfg_guidance: true`) | `workflows` |
| Input goes through CRC32, `zlib`, Base64, or arrives via `argv[1]` / a file | `concolic_search` + `symbolize_at_address` + `symbolize_buffer` (`"rdi"`, `"rbp-0x40"`, `"0x..."`, `"[rsi+8]"`) + `symbolize_length` | `workflows` |
| Single concrete/symbolic run to test a seed, verify a witness, or inspect state/regs/disasm/constraints | `probe_target` (`symbolic: false` for fast verification) | `workflows` |
| Interactive debugging, multi-turn I/O, breakpoints, memory inspection/patching | `start`, `advance`, `bp_add`, `send_bytes`, `regs`, `mem`, `mem_write`, `disasm`, `close` | `debug` |
| Watchpoints, ASLR `syms`/`maps`, `mem_search`, atomic `send_*_advance`, low-level SMT, system VMs, tracing | Enable needed categories (`DYNAMIQ_MCP_CATEGORIES` or `DYNAMIQ_MCP_PROFILE=full`) | `debug_extra`, `symbolic`, `system` |

> **Tip:** Briefly inspect the binary (`objdump`/`readelf`) first when helpful to learn input framing, approximate length, goal `target_addresses`, and failure `avoid_addresses`. If `concolic_search` or `probe_target` reports `0` app constraints or solver `unknown` on opaque checks, switch to mid-execution buffer symbolization or static analysis rather than repeating blind searches.

## Core Rules

1. **Trust session state, not guesses.** Check `state` after stops; `status: "blocked"` (`stop_reason: "syscall_block"`) is inspectable, not an error.
2. **Do not override the runtime binary** unless the user explicitly provides one — the MCP launcher selects `symfit-x86_64` / `qemu-user`.
3. **Close when done:** call `close` at the end of a manual session. (Calling `start` while running automatically closes the previous session.)
4. **Recovery:** If a session becomes stale or inconsistent: `state` → `close` → `start` again. (If an outer sandbox blocks local IPC, review sandbox settings.)

## MCP Profiles & Category Reference Guides

By default `dynamiq-mcp` starts with `DYNAMIQ_MCP_PROFILE=core` (`workflows` + `debug`: **13 tools**). Select presets with `--profile core|workflows|full|primitives` (`DYNAMIQ_MCP_PROFILE`) or compose exact categories with `--categories` (`DYNAMIQ_MCP_CATEGORIES`).

Read the matching reference guide **only when needed**:

| Reference Guide | Paired MCP Categories | Read when... |
|---|---|---|
| [references/workflows.md](references/workflows.md) | `workflows` | Tuning `concolic_search` / `probe_target`, compact seeds, CFG waypoints, mid-buffer decoding (`zlib`/CRC32/Base64), or `argv[1]` / file targets |
| [references/debugging.md](references/debugging.md) | `debug`, `debug_extra` | Driving manual interactive sessions, multi-turn protocols, ASLR/`dlopen` module breakpoints, watchpoints, `mem_search`, or `stdout`/`stderr` polling |
| [references/symbolic.md](references/symbolic.md) | `symbolic` | Manually symbolizing memory/registers (`symbolize_mem`, `symbolize_reg`), querying value `expr`, or stepping through `solve_path_constraint` |
| [references/system-and-tracing.md](references/system-and-tracing.md) | `system` | Booting full-system QEMU VMs (`start_system`), reading physical memory, recording traces (`trace_*`), or scripting replay harnesses (`dynamiq-scripting`) |

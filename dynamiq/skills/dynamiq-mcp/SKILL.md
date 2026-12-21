---
name: dynamiq-mcp
description: 'Use when driving the Dynamiq MCP server (`dynamiq`) for live binary analysis: concolic reachability (`concolic_search`), single-run probing (`probe_target`), interactive debugging, mid-execution buffer symbolization, and path-constraint solving.'
---

# Dynamiq MCP Skill

Use this skill when operating the `dynamiq` MCP tools for dynamic binary analysis, debugging, and SymFit concolic execution.

## Strategy

1. **Understand the target before searching.** Briefly inspect the binary statically when helpful to learn how input enters (stdin, arguments, files), its rough framing/length, goal addresses, and early-exit or failure addresses.
2. **Choose the lightest mechanism that fits:**
   - **Concrete verification or one-shot inspection** → `probe_target` (`symbolic: false` when taint is unnecessary).
   - **Automated path exploration** → `concolic_search` (works best when symbolic taint flows cleanly into branch conditions).
   - **Input behind an opaque stage** (checksums, compression, decoding, encryption, or non-stdin sources like arguments/files) → run concretely past the boundary and symbolize the resulting in-memory buffer via `symbolize_at_address` + `symbolize_buffer` + `symbolize_length`.
   - **Opaque/unsolvable constraints** → if `probe_target` or `concolic_search` yields `0` application constraints or persistent solver `unknown`/UNSAT, pivot to mid-execution buffer symbolization, interactive debugging, or static analysis rather than repeating blind searches.
3. **Iterate from evidence.** Use `probe_target` to confirm whether taint reaches the code of interest, inspect `state`/`regs`/`mem`/`bt` when execution diverges, and always verify candidate inputs concretely.

## Tool Routing

| Goal | Primary tools | Category |
|---|---|---|
| Reach `target_addresses` (directed) or maximize coverage via concolic search | `concolic_search` | `workflows` |
| Run once to verify an input, check taint reachability, or inspect stops | `probe_target` | `workflows` |
| Interactive debugging, breakpoints, backtraces, memory/register inspection & patching | `start`, `close`, `state`, `advance`, `bp_add`, `send_bytes`, `close_stdin`, `regs`, `mem`, `mem_write`, `disasm`, `bt` | `debug` |
| Watchpoints, symbol/map queries, memory search, atomic I/O, low-level SMT, VMs, tracing | Call `enable_tools {"categories": ["debug_extra" | "symbolic" | "system"]}` mid-session | `debug_extra`, `symbolic`, `system` |

## Core Workflows (`workflows` Category)

### `concolic_search`
- **Declarative seeds:** prefer compact specifications (`input_length`, `fill_byte`, short `seed_hex`/`seed_utf8` prefixes, sparse `seed_patches`, `append_newline`, or `use_last_best: true`) over large inline hex buffers.
- **Mode & branch policy:** pass `target_addresses` for directed search (CFG-gradient guided toward targets), or omit `target_addresses` to maximize code coverage and discover indirect call targets. Pass failure/early-exit PCs in `avoid_addresses`. Branch flipping defaults to `branch_policy: "context_sensitive"` `(pc, direction, calling_context)` and persists covered tuples/traces per binary across runs; switch to `"path_sensitive"` (full symbolic branch trace) when a target revisits the same branches along distinct stateful paths. For multi-stage targets, chain calls via `use_last_best: true` or `seed_hex`.
- **Mid-execution buffer & non-stdin mode:** set `symbolize_at_address` to a post-transform or entry PC, `symbolize_buffer` to the buffer location (literal address, register expression, or single pointer dereference), and `symbolize_length` to its byte length. Supply concrete framing via `args` (default stdin is skipped automatically when no stdin seed is given) or a concrete stdin seed. The search returns `solved_buffer_hex`, which you can re-wrap into the outer format if needed and verify concretely.

### `probe_target`
Runs the target once until any address in `addresses` (or exit/timeout), returning `matched`, `matched_address`, `state`, newest path `constraints`, and optional `registers` or `disassembly`. Skips default stdin automatically when `args` is passed without an explicit stdin seed (or with `input_length: 0`).

## Session Rules
1. **Trust observed state.** Check `state` after stops; a blocked syscall (`stop_reason: "syscall_block"`) is inspectable, not an error.
2. **Use the configured runtime.** Do not override the emulator binary unless explicitly requested.
3. **Clean up & recover.** Call `close` when finished with manual sessions. If a session becomes inconsistent, `state` → `close` → `start` fresh.

## Specialized Reference Guides (Read On Demand)

Default MCP profile is `DYNAMIQ_MCP_PROFILE=core` (`workflows` + `debug` + `enable_tools`). Load additional categories dynamically mid-session with `enable_tools {"categories": ["..."]}` (or at startup via `--profile` / `--categories`).

| Reference Guide | Paired Categories | Read when... |
|---|---|---|
| [references/debugging.md](references/debugging.md) | `debug`, `debug_extra` | Driving manual interactive sessions, multi-turn protocols, shared-library breakpoints, watchpoints, memory search, or output polling |
| [references/symbolic.md](references/symbolic.md) | `symbolic` | Manually symbolizing memory/registers, inspecting symbolic expressions, or stepping through individual SMT solves |
| [references/system-and-tracing.md](references/system-and-tracing.md) | `system` | Running full-system VMs, reading physical memory, recording execution traces, or building scripted replay harnesses |

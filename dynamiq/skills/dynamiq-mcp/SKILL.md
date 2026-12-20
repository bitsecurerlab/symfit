---
name: dynamiq-mcp
description: 'Use when driving the Dynamiq MCP server (`dynamiq`) for live binary sessions: concolic reachability (`concolic_search`), single-run probing (`probe_stdin`), breakpoints, watchpoints, memory/register inspection, mid-execution buffer symbolization, and path-constraint solving.'
---

# Dynamiq MCP Skill

Use this skill when operating the `dynamiq` MCP tools for live binary debugging and SymFit concolic analysis.

## Choosing the Right Tool

| Situation | Recommended tool |
|---|---|
| Find stdin bytes that reach `target_addresses` (multi-branch checks, CSP/arithmetic, SSE2 FP, large call-graph mazes) | `concolic_search` (default `cfg_guidance: true`) |
| Stdin goes through a checksum (`CRC32`/`Adler32`), decompression (`zlib`), Base64/hex decode, OR input comes from `argv[1]` / a file | `concolic_search` with concrete envelope / `args` + `symbolize_at_address` + `symbolize_buffer` (`"rdi"`, `"rbp-0x40"`, `"0x..."`, or pointer deref `"[rsi+8]"` for `argv[1]`) + `symbolize_length` |
| Single concrete/symbolic run to test a seed, verify a witness, or inspect constraints/regs/disasm at a stop | `probe_stdin` (`symbolic: false` for fast verification) |
| Non-stdin inputs (`argv`/files/env), multi-turn interactive protocols, watchpoints, shared-library ASLR breakpoints, register symbolization, or system-mode VMs | Composable primitives (`start`, `advance`, `bp_add`, `watch`, `mem_write`, `symbolize_mem`, `symbolize_reg`, `solve_path_constraint`, etc.) |
| Concrete inspection only (reading a register, memory region, or confirming a call) | Concrete tools (`regs`, `mem`, `bp_add`, `probe_stdin {"symbolic": false}`) — skip symbolic taint |

> **Tip:** Before calling `concolic_search`, take a quick look at the binary (`objdump`/`readelf`) when helpful to learn how stdin is framed (fixed binary vs. newline-terminated text), approximate byte length, goal `target_addresses`, and failure `avoid_addresses`. If `concolic_search` or `probe_stdin` reports `0` app constraints or solver `unknown` on opaque/cryptographic checks, switch to static analysis or mid-execution buffer symbolization rather than repeating blind searches.

## Core Rules

1. **Trust session state, not guesses.** Resolve unstripped symbols with `syms` (`loaded_address` for `bp_add`); for stripped non-PIE binaries, pass hex addresses directly to `advance {"mode":"continue", "until_any_address":["0x..."]}` or `bp_add`.
2. **Do not override the runtime binary** unless the user explicitly provides one — the MCP launcher selects `symfit-x86_64` / `qemu-user`. Use `start_system` (with `qemu_args`) for full-system VMs.
3. **Inspect after stops**: `state` → `stdout` / `stderr` → `regs`, `bt`, `disasm`, `mem`, `expr`, or path constraints. `status: "blocked"` (`stop_reason: "syscall_block"`) is inspectable, not an error.
4. **Close when done**: call `close` at the end of a manual session. (Calling `start` while running automatically closes the previous session.)

## High-Level Workflows (`concolic_search`, `probe_stdin`)

Exposed by default unless `DYNAMIQ_MCP_PRIMITIVES_ONLY=1`.

### 1. Direct stdin search (`concolic_search`)
- **Compact declarative seeds**: prefer `input_length` + `fill_byte` (default `0`; use `65` + `append_newline: true` for line-buffered ASCII), short `seed_hex`/`seed_utf8` prefixes, `seed_patches`, or `use_last_best: true` instead of long inline hex strings.
- **Avoid paths**: pass failure/exit PCs in `avoid_addresses` to stop dead paths early.
- **Large multi-function binaries**: `cfg_guidance: true` (default) builds a static CFG edge-distance map from `target_addresses` (and optional `waypoint_addresses`) via `objdump` to steer through call-graph mazes and break self-loops early.

### 2. Mid-execution buffer, `argv[1]`, and file-input symbolization (`concolic_search`)
When raw stdin passes through CRC32, `zlib` `uncompress`/`inflate`, Base64, or decryption—or when input arrives via `argv[1]` or a file rather than stdin—do **not** symbolize raw stdin through the decoder:
1. Find the post-decode/entry PC (`symbolize_at_address`), buffer location (`symbolize_buffer`: hex address `"0x407100"`, register expr `"rdi"` / `"rbp-0x40"`, or single pointer deref `"[rsi+8]"` for `argv[1]` at `main` / `"[rdi+0x10]"` for struct fields), and byte length (`symbolize_length`).
2. Pass `args` (for `argv`/file targets, omitting stdin seeds skips default stdin) or a valid concrete envelope in `seed_hex`/`seed_utf8` (e.g., compressed/encoded dummy zeros):
   ```json
   {"target":"./target.elf", "target_addresses":["0x..."], "seed_hex":"<valid_envelope>",
    "symbolize_at_address":"<post_decode_pc>", "symbolize_buffer":"rdi", "symbolize_length":68}
   ```
   Optional: `buffer_seed_hex` overrides the initial decoded buffer bytes on iteration 1.
3. `concolic_search` runs concretely to `symbolize_at_address`, mutates and symbolizes guest memory via `mem_write` + `symbolize_mem`, solves the inner logic, and returns `solved_buffer_hex`.
4. Re-encode or re-checksum `solved_buffer_hex` into the outer envelope and verify with `probe_stdin {"symbolic": false}` or `gdb`.

### 3. Single-run probe (`probe_stdin`)
Starts/restarts the target, writes stdin (skipped automatically when `args` is passed without a stdin seed, or with `input_length: 0`), breaks at `addresses` (or exit/timeout), and returns `matched`, `matched_address`, `state`, newest `constraints`, and optional `registers` / `disassembly` in one call.

## Composable Primitives & Operational Gotchas

### Operational gotchas (Linux-user & SymFit)
- **SymFit speed**: SymFit's concolic engine is much faster than classic symbolic executors (angr/KLEE); symbolic branches add low overhead.
- **Breakpoint step-off**: `advance {"mode":"continue"}` returns immediately if PC is already on a breakpoint. Step off with `advance {"mode":"insn", "count":1}` or `bp_clear` first.
- **Terminal pause**: on exit (`exit`/`exit_group`) or fatal signal (`SIGABRT`/`SIGSEGV`), SymFit pauses (`state.pending_termination == true`) so `regs`, `bt`, `recent_path_constraints`, `path_constraint_closure`, and `solve_path_constraint` still work until `close`.
- **Branch labels vs. value labels**: `solve_path_constraint` and `path_constraint_closure` take a *branch-condition* label from `recent_path_constraints` (whereas `expr` takes a *value* label from `regs`/`mem`). `path_constraint_closure` excludes the root label itself from `constraints`.
- **Walk past `constraints[0]`**: the newest constraint is often an UNSAT tail check; walk `constraints[1..]` to find `sat` flips and verify candidates in a fresh run (`solve_path_constraint` returns candidates, not proofs).
- **Memory RPC limits**: `mem`, `mem_write`, and `symbolize_mem` support up to **4096 bytes** per call (chunk larger regions across calls). `symbolize_mem` returns `base_offset`; map solver offsets back via `buf[offset - base_offset] = value`.

### Manual debugging & symbolic patterns
- **Race multiple PCs**: `advance {"mode":"continue", "until_any_address":["0x...", "0x..."]}` (1–64 addresses; returns `matched`, `matched_pc`, `last_insn_pc`).
- **ASLR / `dlopen` shared libraries**: prefer module-relative breakpoints (`bp_add {"module":"libfoo.so", "offset":"0xad1548"}` or `"symbol":"..."`) instead of cached absolute addresses.
- **Interactive / atomic stdin**: `send_line`, `send_bytes`, `send_file` (with optional `"symbolic": true`, preserving chunk order and mixed concrete+symbolic chunks), plus `close_stdin` for EOF-driven readers. When input may immediately trigger a breakpoint/watchpoint, use `send_bytes_advance` or `send_line_advance` to avoid races. While `stop_reason == "syscall_block"`, `regs`/`mem`/`disasm`/`maps`/`syms`/`symbolize_mem` all work.
- **Manual mid-execution symbolization**: `start` → `send_bytes {"symbolic": false}` → `advance {"until_any_address":["<pc>"]}` → `regs` → optional `mem_write` → `symbolize_mem` (or `symbolize_reg {"register":"rax"}`) → `advance` → `recent_path_constraints` → `solve_path_constraint` (or `expr` for a value label).
- **Memory search**: `mem_search {"pattern_hex":"0000000c6a502020"}` (optional `start`/`end`; searches readable `maps` by default).
- **Watchpoints**: `watch {"address":"0x...", "size":8, "mode":"write"}` (`"read"` or `"write"`, up to 1024 each). Persistent until `watch_clear` (clears all); traps before the overlapping access (`state.stop_reason == "watchpoint"`, `state.watchpoint.pc`/`hit_address`/`hit_size`), and continuing executes that access once without re-trapping.
- **System-mode VM**: `start_system {"arch":"x86_64", "qemu_args":["-machine","pc","-display","none","-S"]}`, `mem {"address":"0x7c00", "size":4, "address_space":"physical"}`. System mode uses VM serial/devices rather than Dynamiq stdin.
- **Complex external harnesses**: for multi-file or custom-protocol harnesses (e.g., FFmpeg), use the `dynamiq-scripting` helper `solve_for` with a replay adapter.

## Tool Reference

- **Workflows**: `concolic_search`, `probe_stdin`
- **Lifecycle & control**: `start`, `start_system`, `close`, `caps`, `state`, `advance`, `pause`
- **Breakpoints & watchpoints**: `syms`, `bp_add`, `bp_del`, `bp_list`, `bp_clear`, `watch`, `watch_clear`
- **I/O**: `send_line`, `send_bytes`, `send_file`, `send_line_advance`, `send_bytes_advance`, `close_stdin`, `stdout`, `stderr`
- **Inspection & mutation**: `regs`, `bt`, `disasm`, `mem`, `mem_search`, `mem_write`, `maps`
- **Symbolic & SMT**: `symbolize_mem`, `symbolize_reg`, `expr`, `recent_path_constraints`, `path_constraint_closure`, `solve_path_constraint`
- **Tracing**: `trace_start`, `trace_stop`, `trace_status`, `trace_get`

## Recovery

If a session becomes stale or inconsistent: `state` → `stdout` → `stderr` → `close` → `start` again (and rebuild breakpoints from fresh `syms`). Note: Dynamiq communicates with SymFit over a local RPC socket; if an outer sandbox blocks local IPC, review sandbox settings.

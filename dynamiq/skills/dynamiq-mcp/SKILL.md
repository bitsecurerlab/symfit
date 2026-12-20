---
name: dynamiq-mcp
description: 'Use when driving the Dynamiq MCP server (`dynamiq`) for live binary sessions: concolic reachability (`concolic_search`), single-run probing (`probe_target`), interactive debugging, mid-execution buffer symbolization, and path-constraint solving.'
---

# Dynamiq MCP Skill

Use this skill when operating the `dynamiq` MCP tools for live binary debugging and SymFit concolic analysis.

## Quick Routing

| Task | Start with | Category |
|---|---|---|
| Find stdin bytes reaching `target_addresses` (multi-branch checks, CSP, SSE2 FP, CFG mazes) | `concolic_search` (default `cfg_guidance: true`) | `workflows` |
| Stdin goes through CRC32, `zlib`, Base64, or input arrives via `argv[1]` / a file | `concolic_search` + `symbolize_at_address` + `symbolize_buffer` (`"rdi"`, `"rbp-0x40"`, `"0x..."`, `"[rsi+8]"`) + `symbolize_length` | `workflows` |
| Single concrete/symbolic run to test a seed, verify a witness, or inspect state/regs/disasm/constraints | `probe_target` (`symbolic: false` for fast verification) | `workflows` |
| Interactive debugging, multi-turn I/O, breakpoints, backtraces, memory inspection/patching | `start`, `close`, `state`, `advance`, `bp_add`, `send_bytes`, `close_stdin`, `regs`, `mem`, `mem_write`, `disasm`, `bt` | `debug` |
| Watchpoints, ASLR `syms`/`maps`, `mem_search`, atomic `send_*_advance`, low-level SMT, system VMs, tracing | Enable needed categories (`DYNAMIQ_MCP_CATEGORIES` or `DYNAMIQ_MCP_PROFILE=full`) | `debug_extra`, `symbolic`, `system` |

> **Tip:** Briefly inspect the binary (`objdump`/`readelf`) first when helpful to learn input framing, approximate length, goal `target_addresses`, and failure `avoid_addresses`. If `concolic_search` or `probe_target` reports `0` app constraints or solver `unknown` on opaque checks, switch to mid-execution buffer symbolization or static analysis rather than repeating blind searches.

## Core Workflows (`workflows` Category — Always Enabled in `core`)

### 1. Direct stdin search (`concolic_search`)
- **Compact declarative seeds:** prefer `input_length` + `fill_byte` (default `0`; use `65` + `append_newline: true` for line-buffered ASCII), short `seed_hex`/`seed_utf8` prefixes, `seed_patches`, or `use_last_best: true` over long inline hex strings.
- **Avoid dead paths:** pass failure/exit PCs in `avoid_addresses` to stop dead paths early.
- **Large multi-function binaries:** `cfg_guidance: true` (default) builds a static CFG edge-distance map from `target_addresses` (and optional `waypoint_addresses`) via `objdump` to steer through call-graph mazes and exit self-loops early.

### 2. Mid-execution buffer, `argv[1]`, and file-input symbolization (`concolic_search`)
When raw stdin passes through CRC32, `zlib` `uncompress`/`inflate`, Base64, or decryption — or when input arrives via `argv[1]` or a file — do **not** symbolize raw stdin through the decoder:
1. Find the post-decode or entry PC (`symbolize_at_address`), buffer location (`symbolize_buffer`: hex `"0x407100"`, register expr `"rdi"` / `"rbp-0x40"`, or single pointer deref `"[rsi+8]"` for `argv[1]` at `main` / `"[rdi+0x10]"`), and byte length (`symbolize_length`).
2. Pass `args` (omitting stdin seeds skips default stdin automatically) or a valid concrete envelope in `seed_hex`/`seed_utf8` (e.g., compressed/encoded dummy zeros):
   ```json
   {"target":"./target.elf", "target_addresses":["0x..."], "seed_hex":"<valid_envelope>",
    "symbolize_at_address":"<post_decode_pc>", "symbolize_buffer":"rdi", "symbolize_length":68}
   ```
   Optional: `buffer_seed_hex` overrides initial decoded buffer bytes on iteration 1.
3. `concolic_search` runs concretely to `symbolize_at_address`, mutates and symbolizes guest memory, solves the inner logic, and returns `solved_buffer_hex`. Re-encode or re-checksum `solved_buffer_hex` into the outer envelope and verify with `probe_target {"symbolic": false}` or `gdb`.

### 3. Single-run probe (`probe_target`)
Starts/restarts the target, writes stdin (skipped automatically when `args` is passed without a stdin seed, or with `input_length: 0`), breaks at `addresses` (or exit/timeout), and returns `matched`, `matched_address`, `state`, newest `constraints`, and optional `registers` / `disassembly` in one call.

## Core Rules
1. **Trust session state, not guesses.** Check `state` after stops; `status: "blocked"` (`stop_reason: "syscall_block"`) is inspectable, not an error.
2. **Do not override the runtime binary** unless the user explicitly provides one — the MCP launcher selects `symfit-x86_64` / `qemu-user`.
3. **Close when done:** call `close` at the end of a manual session. (Calling `start` while running automatically closes the previous session.)
4. **Recovery:** If a session becomes stale or inconsistent: `state` → `close` → `start` again.

## Specialized Category Guides (Read On Demand)

Default profile is `DYNAMIQ_MCP_PROFILE=core` (`workflows` + `debug`: **14 tools**). Select presets with `--profile core|workflows|full|primitives` or exact categories with `--categories` (`DYNAMIQ_MCP_CATEGORIES`).

| Reference Guide | Paired MCP Categories | Read when... |
|---|---|---|
| [references/debugging.md](references/debugging.md) | `debug`, `debug_extra` | Driving manual interactive sessions, multi-turn protocols, ASLR/`dlopen` module breakpoints, watchpoints, `mem_search`, or `stdout`/`stderr` polling |
| [references/symbolic.md](references/symbolic.md) | `symbolic` | Manually symbolizing memory/registers (`symbolize_mem`, `symbolize_reg`), querying value `expr`, or stepping through `solve_path_constraint` |
| [references/system-and-tracing.md](references/system-and-tracing.md) | `system` | Booting full-system QEMU VMs (`start_system`), reading physical memory, recording traces (`trace_*`), or scripting replay harnesses (`dynamiq-scripting`) |

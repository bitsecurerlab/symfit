# LLM Playbook for Interactive Dynamic Analysis MCP

This playbook defines the required operating pattern for LLM-driven analysis sessions.

## Core Rules

1. Do not guess runtime addresses.
- For unstripped binaries, resolve symbols per session using `syms` and set breakpoints from `symbols[].loaded_address`.
- For stripped non-PIE binaries, skip repeated `syms` lookups and pass target addresses directly to `advance {"mode":"continue", "until_any_address":["0x..."]}` or `bp_add {"address":"0x..."}`.

2. Queue stdin before advancing when the program reads stdin immediately.
- For non-interactive stdin-driven binaries, call `send_bytes` (with `symbolic: true` for symbolic solving) *before* `advance {"mode":"continue", ...}` so the process does not block on `read()`.
- Only poll `stdout` and `stderr` when the target produces prompt/console output you need to inspect; ignore SymFit engine diagnostic lines like `[TCG-CONFIG]` or `[DIAG-LOAD-L2-ZERO]`.
- Check the compact `state` returned on each tool call (or call `state` explicitly when full diagnostics are needed).

3. Keep the interaction loop tight.
- Interactive CLI target: `start` -> `advance {"mode":"continue"}` -> `stdout`/`stderr` -> `send_line`/`send_bytes` -> `advance {"mode":"continue"}` -> repeat.
- Multi-branch stdin reachability target (when `concolic_search` / `probe_stdin` are exposed by the server): briefly inspect the binary (when helpful) for input format, approximate byte length, goal `target_addresses`, and failure/exit `avoid_addresses`, then use `concolic_search` with compact declarative seeds (`input_length`, `fill_byte`, optional `avoid_addresses` / `append_newline`) instead of manually looping primitives or synthesizing large inline hex strings. Use `probe_stdin` for fast single-run symbolic probes or concrete verification (`symbolic: false`, `use_last_best: true`).
- Checksummed, compressed, or decoded inputs (CRC32, `zlib`/`uncompress`, Base64, decryption): do not symbolize raw stdin through the decoder. Instead, pass a valid concrete envelope in `seed_hex` (e.g., CRC32/zlib/Base64 around dummy bytes) and run `concolic_search` with `symbolize_at_address` set to the post-decode PC plus `symbolize_buffer_register` (e.g., `"rdi"`, `"rbp-0x40"`) or `symbolize_buffer_address` and `symbolize_length`. It runs concretely to `symbolize_at_address`, mutates and symbolizes the decoded guest memory buffer, and returns `solved_buffer_hex` so you can re-encode or re-checksum it into the final stdin witness.
- Manual mid-execution buffer loop (primitives-only): `start` -> `send_bytes {"data_hex":"<valid_envelope>", "symbolic":false}` -> `advance {"mode":"continue", "until_any_address":["<post_decode_pc>"]}` -> `regs` -> optional `mem_write {"address":"<buf_addr>", "data_hex":"..."}` -> `symbolize_mem {"address":"<buf_addr>", "size":N}` -> `advance {"mode":"continue", "until_any_address":["<target_pc>"]}` -> `recent_path_constraints` -> `solve_path_constraint` (remember `symbolize_mem` returns `base_offset`, so patch `buf[offset - base_offset] = value`).
- Manual symbolic loop (when custom per-step control fits better): `start {"target":"./target.elf"}` -> `send_bytes {"data_hex":"...", "symbolic":true}` -> `advance {"mode":"continue", "until_any_address":["<target_pc>"], "timeout":10}` -> if `matched` is false, `recent_path_constraints {"limit":32}` -> `solve_path_constraint {"label":"...", "negate":true}` (walk earlier labels if `constraints[0]` is `unsat`) -> replay patched bytes with `start` + `send_bytes` + `advance` to verify `matched: true`.

4. Use the right input tool.
- `send_line` for menu/prompt-driven interaction.
- `send_bytes` (with `data_hex`) for exact binary payloads.
- `send_file` for very large payload files (preferred over huge inline `send_bytes`).

## Canonical Session Flow

1. `start {"target":"./target.elf"}`
2. If stdin-driven, queue `send_bytes` / `send_line` (set `symbolic: true` for symbolic execution)
3. `advance {"mode":"continue", "until_any_address":["<target_pc>"], "timeout":10}` (or `bp_add` + `advance {"mode":"continue"}`)
4. If `matched` is false during terminal pause (`pending_termination: true` on exit or signal such as `SIGABRT`), inspect `recent_path_constraints` and solve with `solve_path_constraint`
5. Replay candidate bytes in a fresh session (`start` automatically replaces any active session) to confirm `matched: true`
6. `close`

## Symbolic State

- Use `mem` for both concrete bytes and symbolic byte metadata.
- Use `mem_write` while paused to overwrite a guest memory range with concrete bytes (clears stale symbolic labels on that range; call `symbolize_mem` afterward to re-taint).
- Use `regs` for both concrete register values and symbolic register labels.
- Use `symbolize_mem` only while paused to make a guest memory range symbolic (check its returned `base_offset` when mapping solved assignments back into the buffer).
- Use `symbolize_reg` only while paused to make a guest register symbolic.
- After discovering a non-zero label in `regs.result.symbolic_registers` or `mem.result.symbolic_bytes`, use `expr` to inspect that label's symbolic expression.

## Breakpoint Behavior

- `advance` uses one of four modes: `continue`, `insn`, `bb`, or `return`.
- `advance` timeout is non-fatal:
  - treat as `timed_out` (waiting for input/condition), not session failure
  - execution may still be running; never blindly repeat the advance
  - the backend reconnects and makes one best-effort status query
  - read `stdout` + `stderr` + `state` before deciding recovery; failed resync
    leaves cached state running
- `pause` is independent and can be called anytime during an active session.

## Memory/Register Safety Rules

- Always call `regs` immediately before stack memory reads.
- Use `regs.result.registers.rsp` directly for stack `mem` reads.
- If memory read fails:
  - call `maps`
  - verify region coverage and permissions
  - retry with smaller `size`

## Failure Recovery

If behavior is inconsistent, stale, or unexpected:

1. `state`
2. `stdout` + `stderr`
3. `close`
4. `start` fresh
5. re-run `syms` and re-add breakpoints from current `loaded_address`

## Anti-Patterns (Do Not Do)

- Do not hardcode addresses from previous sessions.
- Do not compute `base + offset` manually when `syms` is available.
- Do not send multiple blind inputs without reading output between steps.
- Do not infer stack addresses from patterns (`0x7fff...` etc.); always use live `regs`.

## System-Mode CPU Context

Use a multi-CPU guest (`-smp 2` or `-smp 4`) to exercise SMP. CPU selection
requires a paused VM and the `select_cpu` IA/RPC capability; system-backend
`set_current_cpu(index)` keeps monitor and inspection contexts aligned. A stop
may identify a different triggering CPU, so select the intended CPU again before
inspection. Resume and pause affect the VM as a whole.

Raw user-mode `close` is valid during a pending terminal pause and flushes its
acknowledgement before guest teardown. Raw system-mode `close` requests VM
shutdown. The higher-level session/MCP `close` also manages launched-process
cleanup; do not confuse it with a request to inspect a terminal guest.

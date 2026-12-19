---
name: dynamiq-mcp
description: 'Use when driving the Dynamiq MCP server (`dynamiq`) for live binary sessions: start/advance loops, stdin delivery/EOF, breakpoints, write and read watchpoints, memory inspection/search, symbolic input, symbolic expressions, path-constraint discovery, and path-constraint solving.'
---

# Dynamiq MCP Skill

Use this skill when operating the `dynamiq` MCP tools for live binary analysis and symbolic test-case generation.

## Core Rules

1. Use session data, not guesses.
- For unstripped binaries, resolve runtime addresses with `syms` and use `loaded_address` for `bp_add`.
- For stripped non-PIE binaries, `syms` may return no user symbols — pass the target address directly to `advance {"mode":"continue", "until_any_address":["0x..."]}` or `bp_add {"address":"0x..."}`.
- Treat `regs`, `mem`, `maps`, `bt`, and `state` as the source of truth.

2. Do not choose the runtime binary unless the user explicitly provides one.
- The MCP server launcher controls which `qemu-user` / SymFit binary is used.
- For VM analysis, use `start_system` with explicit `qemu_args` rather than `start`.

3. `advance {"mode":"continue"}` should drive execution.
- It should stop on meaningful execution boundaries such as input wait, breakpoint-like stops, terminal pending-exit, or timeout.
- Do not assume stdout alone is a stop condition.

4. Always inspect after a stop.
- Common follow-up loop: `state` -> `stdout` -> `stderr`.
- Then use `regs`, `bt`, `disasm`, `mem`, `expr`, or path-constraint tools as needed.
- `status: "blocked"` with `stop_reason: "syscall_block"` is inspectable; treat it like a useful stop, not like an error.

5. Close the session when done.
- Use `close` at the end of a workflow.

## When to Use Symbolic Execution

Use symbolic execution when your question is about inputs causing something to happen, not about what is happening in a specific execution.

Appropriate uses:

- Constraint verification
- Reachability questions
- Arithmetic relationship recovery
- Differential path analysis

Inappropriate uses (concrete tools are better):

- Reading a register value at a known program counter value - just use `regs`
- Checking what's in a specific memory region - just use `mem`
- Confirming a function was called - a breakpoint or `until_any_address` is sufficient
- Any question with a concrete, already-known answer

Bear in mind that the concolic execution engine incorporated into Symfit is notably faster than classic symbolic execution tools such as Angr or Klee.
There is likely to be significantly less speed penalty for any symbolic branches taken. If the situation calls for multiple points to be tainted, do
not assume this will result in unmanageably slow execution speed.

## Minimal Loop

1. `start`
2. `state`
3. `advance {"mode":"continue"}`
4. `stdout`
5. `stderr`
6. Repeat until you hit the point you care about
7. `close`

## Operational Gotchas (Linux-User & SymFit)

- **Target path in `start`**: relative paths in the workspace (e.g. `./target.elf`) and workspace paths both work. Calling `start` while a session is already running automatically closes the previous session and starts fresh.
- **Breakpoint step-off**: `advance {"mode":"continue"}` returns immediately if PC already sits on a breakpoint. Step off with `advance {"mode":"insn", "count":1}` or call `bp_clear` before continuing.
- **Terminal pause on exit and fatal signals**: when the guest exits (`exit`/`exit_group`) or hits a fatal signal (`SIGABRT` from `abort()`/`assert()`, `SIGSEGV`, etc.), SymFit enters a terminal pause (`state.pending_termination == true`) rather than tearing down immediately. `regs`, `bt`, `recent_path_constraints`, `path_constraint_closure`, and `solve_path_constraint` all work during terminal pause until `close`.
- **Value labels vs branch labels**: `path_constraint_closure` and `solve_path_constraint` require a *branch-condition* label from `recent_path_constraints` (not a value label from `regs`/`mem`, which uses `expr`).
- **Don't stop at `constraints[0]`**: in `recent_path_constraints`, the newest constraint (`constraints[0]`) is often an unsatisfiable terminal check or loop tail while an earlier constraint (`constraints[1..]`) is `sat` and unlocks the target path. Walk the list and replay promising `sat` candidates in a fresh session.

## Common Tool Patterns

### Basic interactive loop

1. `start {"target":"./target.elf"}`
2. `advance {"mode":"continue"}`
3. `stdout`
4. `stderr`
5. `state`

### Automated concolic reachability & single-run probing (`concolic_search`, `probe_stdin`)

For stdin-driven reachability targets, when `concolic_search` and `probe_stdin` are exposed by the server (enabled by default unless `DYNAMIQ_MCP_PRIMITIVES_ONLY=1`), they sit alongside the base primitives:

1. **Take a brief look at the binary first** (when helpful) to see how stdin is read (fixed-size binary `read`/`fread` vs. newline-terminated `fgets`/`getline`/`scanf`), approximate input length, goal `target_addresses`, and failure/exit `avoid_addresses`.
2. **`concolic_search`**: useful when multi-branch validation, bit/byte arithmetic, or coupled constraints make manual stepping slow. In a single bounded call, it runs iterative SymFit concolic exploration with adaptive branching, local-window deduplication, edge-novelty prioritization past deep constraint windows, and disjoint-patch merging.
   - Pass compact declarative seeds instead of large inline hex buffers: `input_length` + `fill_byte` (default `0` for binary zeros, or `65` + `append_newline: true` for line-buffered ASCII), optional short `seed_hex`/`seed_utf8` prefix, `seed_patches`, or `use_last_best: true` to resume.
   - Pass known failure/exit `avoid_addresses` to stop failing paths immediately and avoid timeout stalls.
   - **CFG-guided search on large multi-function binaries**: `cfg_guidance: true` (default) automatically builds a static inter-procedural + intra-function CFG edge-distance map from `target_addresses` (and optional `waypoint_addresses`) via `objdump`, steering search directly through deep call-graph mazes and exiting self-loops early.
   - **Mid-execution intermediate-buffer symbolization (checksums / compressed / decoded inputs)**: when stdin passes through a checksum (CRC32, Adler32), decompression (`zlib` `uncompress`/`inflate`), Base64/hex decoding, or decryption before reaching the real logic, do NOT symbolize raw stdin through the decoder. Instead, pass a valid concrete envelope in `seed_hex`/`seed_utf8`, set `symbolize_at_address` to the post-decode/post-checksum PC, and set `symbolize_buffer_address` (or `symbolize_buffer_register`, e.g. `"rdi"`, `"rbp-0x40"`) + `symbolize_length`. `concolic_search` runs concretely to `symbolize_at_address`, writes/symbolizes the intermediate guest buffer via `mem_write` + `symbolize_mem`, solves the inner logic, and returns `solved_buffer_hex` so you can re-encode or re-checksum it into the final stdin witness.
   - If the target relies on non-symbolic logic (e.g., cryptographic hashes or opaque checks) or `concolic_search` returns `no_constraints` / `frontier_exhausted` at low depth, switch to `probe_stdin`, base primitives, or direct analysis rather than repeating blind searches.
3. **`probe_stdin`**: runs a single bounded concrete (`symbolic: false`) or symbolic (`symbolic: true`) probe and returns `matched`, `matched_address`, `state`, newest `constraints`, and optional `registers` / `disassembly` in one call — ideal for quick diagnostics or verifying a candidate witness (`use_last_best: true` or `seed_hex`).

### System-mode VM loop

1. `start_system {"arch":"x86_64", "qemu_args":["-machine","pc","-display","none","-S"]}`
2. `state`
3. `regs`
4. `mem {"address":"0x7c00", "size":4, "address_space":"physical"}`
5. `advance {"mode":"continue"}`
6. `stdout`
7. `close`

Use `address_space:"physical"` for guest physical memory. QEMU system-mode
sessions do not support stdin writes through Dynamiq; interact through the VM's
configured serial/devices instead.

### Breakpoint workflow

1. Prefer library-relative breakpoints for ASLR and dlopen'd code:
- `bp_add {"module":"libfoo.so", "offset":"0xad1548"}`
- `bp_add {"module":"libfoo.so", "symbol":"write_frame_8"}`

2. For main-binary symbols, `syms {"name_filter":"main"}` is also fine.
3. `bp_clear`
4. `bp_add {"address":"<loaded_address>"}` or a module-relative form above
5. `advance {"mode":"continue"}`
6. `regs`
7. `bt`
8. `disasm`

### Racing multiple target addresses

Use `advance {"mode":"continue", "until_any_address": [...]}` (backed by the
`resume_until_any_address` RPC method) when you want to stop at whichever of
several candidate addresses is hit first, rather than setting and clearing
breakpoints one at a time. Takes 1 to 64 hex addresses. Returns `matched`,
`matched_pc`, and `last_insn_pc` so you can tell which candidate fired.

### Library-relative breakpoints

Use module-relative breakpoints whenever the target code lives in a shared object, especially one loaded with `dlopen`. Do not manually compute an absolute address from an old run: ASLR means it will change between sessions.

Good:
- `bp_add {"module":"libc.so", "symbol":"malloc"}`
- `bp_add {"module":"libffmpeg.so", "offset":"0xad1548"}`
- `bp_add {"module":"libffmpeg.so", "symbol":"write_frame_8"}`

Dynamiq may query `maps` while the target is running so it can resolve loaded module bases before arming the breakpoint. If the module is not loaded yet, first run to a point after `dlopen`, then retry the module-relative breakpoint. Avoid falling back to absolute addresses unless you are deliberately pinning one specific already-observed runtime address.

Fallback absolute-address flow:
1. `syms {"name_filter":"main"}`
2. `bp_clear`
3. `bp_add {"address":"<loaded_address>"}`
4. `advance {"mode":"continue"}`
5. `regs`
6. `bt`
7. `disasm`

### Exact stdin workflow

Use:
- `send_line` for prompt-driven text input
- `send_bytes` for exact byte sequences
- `send_line_advance` / `send_bytes_advance` when input may immediately hit a breakpoint
- `send_file` for larger payloads

Typical loop:
1. `send_line` or `send_bytes`
2. `advance {"mode":"continue"}`
3. `stdout`
4. `stderr`
5. `state`

If `advance` reports `status: "blocked"` / `stop_reason: "syscall_block"`,
the guest is sleeping in a host syscall such as `read`, `poll`, `recv`, `futex`,
or `wait`. Inspection tools still work there:
- `regs`
- `mem`
- `disasm`
- `maps`
- `syms`
- `symbolize_mem`

Use this to inspect parser buffers or symbolize data before sending more input
or calling `close_stdin`. Avoid setting blind breakpoints just to get an
inspectable state.

If the next input is expected to unblock `read()` and immediately hit a
breakpoint/watchpoint, use the atomic helpers:
- `send_bytes_advance {"data_hex":"...", "timeout":5.0}`
- `send_line_advance {"line":"1", "timeout":5.0}`

These write stdin and then observe the next stop without issuing an extra
resume first, avoiding the race where separate `send_bytes` then `advance`
can run past a breakpoint before the LLM gets the second tool call out.

### Memory search workflow

Use `mem_search` to locate byte signatures, heap metadata, embedded files, or
struct markers without guessing addresses and reading chunks manually.

Examples:
- `mem_search {"pattern_hex":"0000000c6a502020"}`
- `mem_search {"pattern_hex":"0000000c6a502020", "start":"0x4000000000", "end":"0x4200000000"}`

If `start` and `end` are omitted, Dynamiq searches readable mapped regions from
`maps`. Prefer `pattern_hex` for binary signatures with NUL bytes.

### Watchpoint workflow

Use `watch` when you need the exact write that corrupts a watched guest address
range. This is better than breaking every loop iteration and manually checking
the destination pointer. "mode" may be specified as "read" or "write".

Example:
- `watch {"address":"0x41651d47a0", "size":8, "mode":"write"}`
- `advance {"mode":"continue"}`
- inspect `state.watchpoint`, `regs`, `bt`, `disasm`, and `mem`
- `advance {"mode":"continue"}` to let the trapped store execute

Semantics:
- Watchpoints are persistent until `watch_clear` or session close.
- A hit stops before the overlapping store executes.
- Continuing reexecutes that one store once, without immediately trapping on the
  same instruction.
- Later overlapping writes still trap.
- Watchpoints work in both concrete and symbolic SymFit execution modes.

At a hit, expect:
- `state.stop_reason == "watchpoint"`
- `state.watchpoint.mode == "write"`
- `state.watchpoint.address` / `size`: configured watched range
- `state.watchpoint.hit_address` / `hit_size`: actual store range
- `state.watchpoint.pc`: writer instruction

Use `watch_clear` before changing to a different watched object or when a
watchpoint becomes too noisy.

## Symbolic Features

Dynamiq supports two main symbolic workflows:
- symbolic stdin
- explicit symbolization of memory/registers

### Symbolic stdin

Prefer symbolic stdin when the target reads from stdin normally.

Examples:
- `send_line {"line":"AAAA", "symbolic": true}`
- `send_bytes {"data":"AAAA", "symbolic": true}`
- `send_file {"path":"/tmp/payload.bin", "symbolic": true}`

Important:
- Keep byte order exact. Dynamiq preserves stdin chunk order.
- Mixed concrete + symbolic stdin is supported.
- Symbolic stdin does not matter until the guest actually consumes it.

Practical loop:
1. `start`
2. `send_line` / `send_bytes` with `symbolic: true`
3. `advance {"mode":"continue"}` until the input has been consumed
4. Inspect with `regs` or `mem`
5. Use `expr` or path-constraint tools

### Explicit & mid-execution buffer symbolization

Use this whenever the interesting data is **not** raw stdin, or when raw stdin first passes through a checksum (CRC32/Adler32), decompression (`zlib`/`uncompress`), Base64/hex decoding, or decryption before reaching the core validation logic. Marking the decoded intermediate buffer symbolic avoids trying to symbolically invert the checksum or decoder.

**Automated (recommended when `concolic_search` is available):**
1. Inspect the binary briefly to locate the post-decode/post-checksum PC (`symbolize_at_address`), the register or address holding the decoded buffer (`symbolize_buffer_register`, e.g. `"rdi"`, `"rbp-0x40"`, or `symbolize_buffer_address`), and the buffer byte length (`symbolize_length`).
2. Feed a valid concrete envelope (e.g., CRC32/zlib/Base64 around dummy zero bytes) via `seed_hex` or `seed_utf8`:
   - `concolic_search {"target":"./target.elf", "target_addresses":["0x..."], "seed_hex":"<valid_envelope>", "symbolize_at_address":"<post_decode_pc>", "symbolize_buffer_register":"rdi", "symbolize_length":68}`
   - Optional: pass `buffer_seed_hex` to override the initial decoded buffer contents on iteration 1.
3. `concolic_search` runs concretely (`symbolic: false`) to `symbolize_at_address`, writes and symbolizes the intermediate guest memory buffer, solves the inner logic, and returns `solved_buffer_hex`.
4. Re-encode or re-checksum `solved_buffer_hex` into the outer envelope format and verify the final stdin witness (e.g. with `probe_stdin {"symbolic": false}` or `gdb`).

**Manual primitives (`mem_write` + `symbolize_mem`):**
- `start {"target":"./target.elf"}`
- `send_bytes {"data_hex":"<valid_envelope>", "symbolic": false}`
- `advance {"mode":"continue", "until_any_address":["<post_decode_pc>"]}`
- `regs` (read the buffer pointer register)
- Optional: `mem_write {"address":"0x...", "data_hex":"..."}` (writes 1..4096 concrete bytes and clears stale shadow labels)
- `symbolize_mem {"address":"0x...", "size": N}` (returns `base_offset`; up to 4096 bytes)
- `advance {"mode":"continue", "until_any_address":["<target_pc>"]}`
- `recent_path_constraints` -> `solve_path_constraint` (map returned solver assignments back into the buffer via `buf[offset - base_offset] = value`)
- Also available for registers: `symbolize_reg {"register":"rax"}` followed by `advance` -> `regs` / `mem` -> `expr`.

## Expression Workflow

Use this when you want a symbolic expression for a specific byte/register/value.

1. Find a symbolic label from:
- `regs.result.symbolic_registers`
- `mem.result.symbolic_bytes`

2. Call:
- `expr {"label":"0x..."}`

Typical flow:
1. send symbolic input or explicitly symbolize memory/registers
2. `advance`
3. `regs` or `mem`
4. pick the first non-zero label
5. `expr`

## Path-Constraint & Concolic Reachability Workflow

Use this after symbolic data has influenced control flow (especially when generating a stdin witness to reach a target address).

Tools:
- `recent_path_constraints`
- `path_constraint_closure`
- `solve_path_constraint`

Typical concolic reachability loop:
1. `start {"target":"./target.elf"}`
2. `send_bytes {"data_hex":"<N-byte seed>", "symbolic": true}` (match exact required stdin byte length, e.g. all zeros)
3. `advance {"mode":"continue", "until_any_address":["<target_pc>"], "timeout": 10}`
4. Check `result.matched`: if `true`, the current seed already reaches `<target_pc>`!
5. Otherwise (program reached terminal pause on exit or signal like `SIGABRT`), call `recent_path_constraints {"limit": 32}`
6. Inspect the returned `constraints` list. Optionally call `path_constraint_closure {"label":"<label>"}` to inspect the nested constraint chain for a branch label.
7. Call `solve_path_constraint {"label":"<label>", "negate":true}` to get byte `assignments` (`offset` + `value`) for the opposite branch. If `constraints[0]` returns `unsat`, try earlier labels (`constraints[1]`, `constraints[2]`, ...).
8. Patch the returned byte `assignments` into your seed bytes, start a fresh session (`start` + `send_bytes` with `symbolic: true`), and run `advance {"mode":"continue", "until_any_address":["<target_pc>"]}` again to verify reachability or discover deeper constraints along the newly unlocked path.

Note: `path_constraint_closure` returns `root` (the label you asked about) and
`constraints` (the nested closure). `constraints` excludes the root label
itself — don't assume the root is included when walking the chain.

Read the results like this:
- `expression`: the branch condition
- `taken`: which direction was observed in this run
- `pc`: where the condition was recorded

`solve_path_constraint` returns solver candidates: `status`, concrete byte
`assignments`, and optional diagnostic assumptions from the concolic engine.
Treat the output as a candidate, not proof of reachability. For a target PC,
rerun with the returned assignments and verify `matched: true` via `advance` with `until_any_address`.

SymFit constraints are presented in the form of SMT logic formulas. When inspecting
`expr` output, expect expressions like:

`(0xff <= concat(((((0x80 + concat(input(3), input(2)))) >> 8) & 0xffffff), (-128 + input(0))))`

Similarly, path constraint objects include `pc`, `op` (such as `ICmp`), `taken`, and `expression`:

`PC 0x42153529b8  ICmp  taken=True`
`  (((int32_t) 0) <= ((int32_t) concat(((((0x80 + concat(input(3), input(2)))) >> 8) & 0xffffff), ((((-128 + input(0))) >> 7) & 0x1))))`

For complex harnesses such as FFmpeg, do not expect the MCP solver tool to
perform the rerun by itself. Use the scripting helper `solve_for` with a replay
adapter, or manually apply assignments in the harness script and verify a
breakpoint/PC hit. The replay adapter owns harness details such as patching a
seed file, driving WAIT markers, closing stdin, and deciding whether the target
PC was truly reached.

If the harness is fast, let the replay adapter return additional `candidates`
from each missed replay. The scripting helper will explore those breadth-first
up to `max_replays`, rather than stopping after one flip per branch from the
original run.

Good times to query path constraints:
- after a branch-oriented breakpoint
- after a symbolic failure path like `You lose!`
- during terminal pending-exit before final process teardown

## End-to-End Symbolic Example

Goal: send symbolic stdin, reach or inspect a symbolic branch, solve for the opposite direction, and verify.

1. `start {"target":"./target.elf"}`
2. `send_bytes {"data_hex":"00000000", "symbolic": true}`
3. `advance {"mode":"continue", "until_any_address":["0x4011d6"], "timeout": 10}`
4. `state`
5. `recent_path_constraints {"limit": 16}`
6. walk `constraints` to pick a branch label (e.g. `constraints[0].label` or earlier if `unsat`)
7. `path_constraint_closure {"label":"<that label>"}`
8. `solve_path_constraint {"label":"<that label>", "negate":true}`
9. patch returned `assignments` into the seed bytes, call `start` again, and replay with `send_bytes` + `advance {"mode":"continue", "until_any_address":["0x4011d6"]}`
10. if needed, use `regs` or `mem` to find a specific symbolic value label and inspect with `expr {"label":"0x..."}`

## Tool Guide

- `start`: begin a session
- `close`: terminate the session
- `state`: current lifecycle and stop state
- `advance`: main motion control
- `pause`: force a pause while running
- `syms`: resolve runtime symbols for this session
- `bp_add` / `bp_del` / `bp_clear` / `bp_list`: breakpoint management
- `watch` / `watch_clear`: persistent read/write watchpoints for guest memory ranges
- `stdout` / `stderr`: incremental stream reads
- `send_line` / `send_bytes` / `send_file`: stdin delivery
- `send_line_advance` / `send_bytes_advance`: atomic stdin delivery plus continue-stop wait
- `close_stdin`: close stdin so EOF-driven readers stop blocking
- `regs`: register snapshot and symbolic register labels
- `mem`: memory bytes and symbolic byte labels
- `mem_search`: search guest memory for byte patterns
- `disasm`: instruction view around an address
- `bt`: quick call-chain context
- `maps`: guest memory map summary
- `symbolize_mem` / `symbolize_reg`: explicit symbolic injection
- `expr`: symbolic expression for one label
- `recent_path_constraints`: newest observed path conditions
- `path_constraint_closure`: nested constraint closure for one branch label (excludes the root label itself)
- `solve_path_constraint`: solve a path-condition label for its current or opposite direction
- `trace_start` / `trace_stop` / `trace_status` / `trace_get`: trace capture workflow

## Recovery

If the session looks stale or inconsistent:
1. `state`
2. `stdout`
3. `stderr`
4. `close`
5. `start` again
6. rebuild breakpoints from fresh `syms`

## Notes

- Relative workspace paths (e.g. `./target.elf`) and workspace paths both work in `start`.
- Do not reuse addresses from earlier sessions when ASLR/PIE is enabled.
- For stack inspection, get `rsp` from `regs` first.
- For stdin-driven symbolic analysis, prefer `send_line` / `send_bytes` / `send_file` with `symbolic: true` over manual post-read buffer symbolization.
- Query path constraints only after the symbolic bytes have actually affected control flow.
- `mem` reads are capped at 256 bytes per call (backed by `read_memory`); chunk larger reads across multiple calls.
- Likewise, `symbolize_mem` is capped at 256 bytes per call.
- Currently, there is a maximum of 1024 read and 1024 write watchpoints that may be set at any given time. At this time, watchpoints cannot be cleared on an individual basis. A call to clear watchpoints will result in all being lost.
- Beware that Dynamiq will need RPC calls to be functioning correctly to communicate with the Symfit backend. If sandboxing is being employed, this may prevent API calls from functioning properly. It may help to review an environmental constraints should this issue arise.
- `send_line` / `send_bytes` are layered on top of the lower-level `queue_stdin_chunk` RPC method, which only records chunk metadata (size, symbolic flag) and reserves a symbolic stream offset — it does not itself push bytes into the target's stdin. You shouldn't need to call it directly; it's noted here so blocked-on-read states make sense when inspecting `state.pending_stdin_bytes` / `state.pending_symbolic_stdin_bytes`.



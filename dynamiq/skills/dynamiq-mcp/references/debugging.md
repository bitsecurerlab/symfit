# Interactive Debugging (`debug` & `debug_extra` Categories)

- **`debug` (default `core` profile, 12 tools):** `start`, `close`, `state`, `advance`, `bp_add`, `send_bytes`, `close_stdin`, `regs`, `mem`, `mem_write`, `disasm`, `bt`
- **`debug_extra` (`enable_tools {"categories":["debug_extra"]}` or `--profile full`, 16 tools):** `bp_del`, `bp_list`, `bp_clear`, `watch`, `watch_clear`, `send_line`, `send_file`, `send_bytes_advance`, `send_line_advance`, `stdout`, `stderr`, `maps`, `syms`, `mem_search`, `pause`, `caps`

## Core Patterns (`debug`)
- **Race multiple PCs:** `advance {"mode":"continue", "until_any_address":["0x...", "0x..."]}` (1–64 addresses; returns `matched`, `matched_pc`, `last_insn_pc`).
- **Breakpoint step-off:** `advance {"mode":"continue"}` returns immediately if PC is already on a breakpoint. Step off with `advance {"mode":"insn", "count":1}` first (or `bp_clear` in `debug_extra`).
- **EOF-driven readers:** call `close_stdin` after `send_bytes` so programs reading until EOF do not block.
- **Blocked syscalls:** `status: "blocked"` (`stop_reason: "syscall_block"`) is inspectable — `regs`, `mem`, `disasm`, `mem_write` all work while paused or blocked.
- **Terminal pause:** on `exit`/`exit_group` or fatal signals (`SIGABRT`/`SIGSEGV`), SymFit pauses (`state.pending_termination == true`) so inspection still works until `close`.
- **Memory RPC limit:** `mem` and `mem_write` support up to **4096 bytes** per call in user mode and **256 bytes** in system mode (chunk larger regions across calls).

## Extended Patterns (`debug_extra`)
- **ASLR / dynamically loaded libraries:** resolve symbols with `syms` (`loaded_address`), and prefer module-relative breakpoints (`bp_add {"module":"<libname>", "offset":"<hex_offset>"}` or `"symbol":"<name>"`) over cached absolute addresses.
- **Interactive / atomic I/O:** use `send_line`, `send_file`, or atomic `send_bytes_advance` / `send_line_advance` when input may immediately trigger a breakpoint or watchpoint. Poll output with `stdout` / `stderr`.
- **Memory search:** `mem_search {"pattern_hex":"<hex_bytes>"}` (optional `start`/`end`; searches readable `maps` by default).
- **Watchpoints:** `watch {"address":"0x...", "size":8, "mode":"write"}` (`"read"` or `"write"`, up to 1024 each). Persistent until `watch_clear`; traps before the overlapping access (`state.stop_reason == "watchpoint"`, `state.watchpoint.pc`/`hit_address`/`hit_size`), and continuing executes that access once without re-trapping.

# Low-Level Symbolic & SMT Primitives (`symbolic` Category)

**MCP tools (7):** `symbolize_mem`, `symbolize_reg`, `expr`, `recent_path_constraints`, `path_constraint_closure`, `solve_path_constraint`, `constraint_pc_filter`  
**Enable:** `enable_tools {"categories":["symbolic"]}` mid-session, `--categories workflows,debug,symbolic`, or `--profile full`.

Use these when a target does not fit `concolic_search` (e.g., multi-turn interactive protocols, custom register symbolization, live OS kernel drivers, or inspecting individual value expressions).

## Manual Mid-Execution Symbolization Sequence
1. `start` (or `start_system`) → feed concrete setup input → `advance {"mode":"continue", "until_any_address":["<pc>"]}`
2. Inspect target address via `regs` (and optionally patch guest bytes with `mem_write`).
3. *(Recommended for full-system kernels or noisy libraries)* Exclude specific noisy code ranges (denylist) from taint and constraint recording:
   `constraint_pc_filter {"ranges":[{"start":"0x...", "end":"0x..."}]}` (pass `ranges: []` to clear, or omit `ranges` to inspect). Ranges listed here are **suppressed** for both taint propagation and path constraints—avoid excluding helpers that copy or spill tainted data (such as `copy_from_user` or active callees).
4. Mark buffer or register symbolic:
   - `symbolize_mem {"address":"0x...", "size":64}` (up to **4096 bytes** per call in user mode, **64 KiB** in system mode — see `caps.max_symbolize_bytes`; returns `base_offset` — map solver offsets back via `buf[offset - base_offset] = value`).
   - Or `symbolize_reg {"register":"rax"}`.
5. `advance {"mode":"continue", ...}` to reach a check or terminal pause (`pending_termination == true`).
6. Inspect `recent_path_constraints`, then negate with `solve_path_constraint`.

## Operational Gotchas
- **Branch labels vs. value labels:** `solve_path_constraint` and `path_constraint_closure` take a *branch-condition* label from `recent_path_constraints`, whereas `expr` takes a *value* label from `regs` or `mem`. `path_constraint_closure` excludes the root label itself from `constraints`.
- **Walk past `constraints[0]`:** the newest constraint is often an UNSAT tail check; walk `constraints[1..]` to find `sat` flips and always verify candidate bytes in a fresh run (`solve_path_constraint` returns candidates, not proofs).
- **Mixed concrete + symbolic stdin:** `send_bytes {"symbolic": true}` preserves chunk order and lets concrete and symbolic chunks coexist in the same stream (user-mode Linux only; in system mode, symbolize in-memory buffers or registers directly after reaching the handler).

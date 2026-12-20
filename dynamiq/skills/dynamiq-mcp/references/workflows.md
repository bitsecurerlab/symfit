# Concolic Workflows (`workflows` Category)

**MCP tools:** `concolic_search`, `probe_target`  
**Enable:** included in default `core` and `workflows` profiles (`--categories workflows`).

## 1. Direct stdin search (`concolic_search`)
- **Compact declarative seeds:** prefer `input_length` + `fill_byte` (default `0`; use `65` + `append_newline: true` for line-buffered ASCII), short `seed_hex`/`seed_utf8` prefixes, `seed_patches`, or `use_last_best: true` over long inline hex strings.
- **Avoid dead paths:** pass failure/exit PCs in `avoid_addresses` to stop dead paths early.
- **Large multi-function binaries:** `cfg_guidance: true` (default) builds a static CFG edge-distance map from `target_addresses` (and optional `waypoint_addresses`) via `objdump` to steer through call-graph mazes and exit self-loops early.

## 2. Mid-execution buffer, `argv[1]`, and file-input symbolization (`concolic_search`)
When raw stdin passes through CRC32, `zlib` `uncompress`/`inflate`, Base64, or decryption — or when input arrives via `argv[1]` or a file rather than stdin — do **not** symbolize raw stdin through the decoder:
1. Find the post-decode or entry PC (`symbolize_at_address`), buffer location (`symbolize_buffer`), and byte length (`symbolize_length`):
   - Hex address: `"0x407100"`
   - Register expression: `"rdi"`, `"rbp-0x40"`
   - Single-level pointer deref: `"[rsi+8]"` for `argv[1]` at `main`, or `"[rdi+0x10]"` for struct/file buffers
2. Pass `args` (omitting stdin seeds skips default stdin automatically) or a valid concrete envelope in `seed_hex`/`seed_utf8` (e.g., compressed/encoded dummy zeros):
   ```json
   {"target":"./target.elf", "target_addresses":["0x..."], "seed_hex":"<valid_envelope>",
    "symbolize_at_address":"<post_decode_pc>", "symbolize_buffer":"rdi", "symbolize_length":68}
   ```
   Optional: `buffer_seed_hex` overrides the initial decoded buffer bytes on iteration 1.
3. `concolic_search` runs concretely to `symbolize_at_address`, mutates and symbolizes guest memory, solves the inner logic, and returns `solved_buffer_hex`.
4. Re-encode or re-checksum `solved_buffer_hex` into the outer envelope and verify with `probe_target {"symbolic": false}` or `gdb`.

## 3. Single-run probe (`probe_target`)
Starts/restarts the target, writes stdin (skipped automatically when `args` is passed without a stdin seed, or with `input_length: 0`), breaks at `addresses` (or exit/timeout), and returns `matched`, `matched_address`, `state`, newest `constraints`, and optional `registers` / `disassembly` in one call.
- Use `symbolic: false` for fast concrete verification of candidate inputs.
- Use `symbolic: true` (default) to check whether taint reaches the app (`app_constraint_count > 0`) before launching a larger search.

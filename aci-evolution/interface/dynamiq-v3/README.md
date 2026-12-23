# Dynamiq ACI Concolic Workflow Bundle (v3)

This bundle preserves all base Dynamiq MCP tools and `AnalysisSession` semantics
while exposing the promoted bounded workflow tools (`aci_concolic_search` and
`aci_probe_target`) backed directly by `dynamiq.workflows.concolic`.

## Choosing the Right Workflow

1. **Take a brief look at the binary first**: before calling `aci_concolic_search`,
   quickly inspect how the binary reads stdin (fixed-width little-endian scalars,
   CLI/struct headers, or newline-terminated text), its approximate input length,
   and both the goal `target_addresses` and failure/exit `avoid_addresses`. Passing
   a targeted `seed_hex` / `seed_patches` / `input_length` lets SymFit focus on the
   hard constraints instead of rediscovering framing or length fields from scratch.
2. **When `aci_concolic_search` is most effective**: use it for multi-branch input
   validation, coupled arithmetic/comparison/CSP constraints, SSE2 IEEE-754
   floating-point checks, state machines, large call-graph mazes (passing `target_addresses`
   selects directed mode, which builds a persistent CFG edge-distance map
   automatically; omit it for coverage mode),
   and struct/buffer validation where SymFit's SMT solver can systematically invert
   branches. In a single call, it starts/restarts the target, taints stdin
   symbolically, closes stdin EOF cleanly so EOF-sensitive targets do not stall,
   filters shared-library/tautology/duplicate-label constraints, balances exploit
   and shallow-explore frontiers, and replays until reached or budget expires.
3. **Mid-execution intermediate-buffer symbolization (checksums, decompression,
   and decoded inputs)**: when raw stdin passes through a checksum (CRC32/Adler32),
   decompression (`zlib` `uncompress`/`inflate`), Base64/hex decoding, or decryption
   before reaching the core logic—or when input comes from `argv[1]` or a file—do
   not try to invert the decoder through stdin taint. Instead, feed a valid concrete
   envelope in `seed_hex`/`seed_utf8` (or pass `args`), set `symbolize_at_address`
   to the post-decode/entry PC, and pass `symbolize_buffer` (a hex address like
   `"0x407100"`, a register expression like `"rdi"` / `"rbp-0x40"`, or a pointer
   dereference like `"[rsi+8]"` for `argv[1]` at `main` or `"[rdi+0x10]"`) +
   `symbolize_length`. `aci_concolic_search` runs concretely to `symbolize_at_address`, mutates and
   symbolizes the intermediate guest buffer, solves the inner logic, and returns
   `solved_buffer_hex` so you can re-encode or re-checksum it into the final witness.
4. **When hybrid static + dynamic or direct static analysis fits better**:
   - Use `aci_probe_target` once to test a concrete/symbolic seed and inspect
     `app_constraint_count`, `constraints`, `state`, and optional `registers` /
     `disassembly`.
   - If `aci_probe_target` or `aci_concolic_search` reports `0` symbolic constraints
     or solver `unknown` on opaque/nonlinear checks, switch immediately to static
     analysis (`objdump` + Python) rather than repeating blind searches.
   - On very large multi-stage CLI parsers or state machines, combine static
     analysis (e.g., extracting CLI option layout or decoder format with Python)
     with `aci_probe_target` / `aci_concolic_search` (`seed_hex`, `seed_patches`,
     `symbolize_at_address`, `use_last_best: true`).
5. **Use compact declarative seeds**:
   - Prefer `input_length: N`, `fill_byte`, `seed_patches: [{"offset": ..., "value": ...}]`,
     or short `seed_hex` / `seed_utf8` prefixes over long literal hex strings.
   - Resume from partial progress with `use_last_best: true` instead of copying
     `best_input_hex`.

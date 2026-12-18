# Dynamiq ACI Concolic Workflow Bundle (v3)

This bundle preserves all base Dynamiq MCP tools and `AnalysisSession` semantics
while exposing the promoted bounded workflow tools (`aci_concolic_search` and
`aci_probe_stdin`) backed directly by `dynamiq.workflows.concolic`.

## Choosing the Right Workflow

1. **Take a brief look at the binary first**: before calling `aci_concolic_search`,
   quickly inspect how the binary reads stdin (fixed-width little-endian scalars,
   CLI/struct headers, or newline-terminated text), its approximate input length,
   and both the goal `target_addresses` and failure/exit `avoid_addresses`. Passing
   a targeted `seed_hex` / `seed_patches` / `input_length` lets SymFit focus on the
   hard constraints instead of rediscovering framing or length fields from scratch.
2. **When `aci_concolic_search` is most effective**: use it for multi-branch input
   validation, coupled arithmetic/comparison/CSP constraints, state machines, and
   struct/buffer validation where SymFit's SMT solver can systematically invert
   branches. In a single call, it starts/restarts the target, taints stdin
   symbolically, closes stdin EOF cleanly so EOF-sensitive targets do not stall,
   filters shared-library/tautology/duplicate-label constraints, balances exploit
   and shallow-explore frontiers, and replays until reached or budget expires.
3. **When hybrid static + dynamic or direct static analysis fits better**:
   - Use `aci_probe_stdin` once to test a concrete/symbolic seed and inspect
     `app_constraint_count`, `constraints`, `state`, and optional `registers` /
     `disassembly`.
   - If `aci_probe_stdin` or `aci_concolic_search` reports `0` symbolic constraints
     (e.g., SSE2 floating-point code or opaque external checks), switch immediately
     to static analysis (`objdump` + Python) rather than repeating blind searches.
   - On very large call-graph mazes or multi-stage CLI parsers, combine static
     analysis (e.g., extracting the call graph or CLI option layout with Python)
     with `aci_probe_stdin` / `aci_concolic_search` (`seed_hex`, `seed_patches`,
     `use_last_best: true`) rather than relying on blind zero-seed search alone.
4. **Use compact declarative seeds**:
   - Prefer `input_length: N`, `fill_byte`, `seed_patches: [{"offset": ..., "value": ...}]`,
     or short `seed_hex` / `seed_utf8` prefixes over long literal hex strings.
   - Resume from partial progress with `use_last_best: true` instead of copying
     `best_input_hex`.

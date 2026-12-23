# Dynamiq ACI Concolic Workflow Bundle

> [!NOTE]
> Archived bundle kept for reproducibility of the Generation 5 results in
> [DESIGN_AND_PROGRESS.md](../../DESIGN_AND_PROGRESS.md). Its `aci_*` tools and
> parameters (for example `aci_probe_stdin`) predate the current
> Dynamiq workflows; the maintained versions are `concolic_search` and
> `probe_target` in `dynamiq/src/dynamiq/workflows/concolic.py`.

This bundle preserves all base Dynamiq MCP tools and `AnalysisSession` semantics
while adding two deterministic, bounded workflow tools (`aci_concolic_search` and
`aci_probe_stdin`) for automated symbolic exploration and single-run probing.

## Choosing the Right Workflow

1. **Take a brief look at the binary first**: before calling `aci_concolic_search`,
   quickly check how the binary reads stdin (`read`/`fread` fixed-size bytes vs
   `fgets`/`getline`/`scanf` newline-terminated text), the expected input length,
   and both the goal `target_addresses` and failure/exit `avoid_addresses`. Passing
   accurate `input_length`, `append_newline`, and `avoid_addresses` prevents 5-second
   `SessionTimeoutError` stalls and cuts search iterations substantially.
2. **When `aci_concolic_search` is most effective**: use it for multi-branch input
   validation, byte/bit arithmetic, state machines, and coupled path constraints
   where SymFit's SMT solver can systematically invert branches. In a single call,
   it starts/restarts the target, taints stdin symbolically, advances toward
   `target_addresses`, filters duplicate-label, tautology, and shared-library
   (`libc`/`malloc`) constraints (falling back to library constraints only when
   application constraints are absent or exhausted), uses adaptive branching with
   distinct-PC diversity and persistent-UNSAT backoff (so search does not get
   trapped inside a deep non-target loop or unsolvable check), maintains stable
   local-window deduplication and unique-edge novelty prioritization even when
   constraint depth saturates `constraint_limit`, and replays until reached or
   budget expires.
3. **When another approach or base primitives fit better**:
   - Prefer calling `aci_probe_stdin` once instead of manually chaining `start`,
     `write_stdin`, `break_at_addresses`, `get_state`, and
     `recent_path_constraints`. Check `app_constraint_count` and
     `library_constraint_count` in the probe response: if symbolic constraints
     appear on the validation path, switch to `aci_concolic_search`; if the
     binary relies on non-symbolic logic (e.g., cryptographic hashes, heavy
     floating-point, or opaque external checks) or `aci_probe_stdin` /
     `aci_concolic_search` returns `no_constraints` or `frontier_exhausted` at
     low depth, use base Dynamiq primitives (`get_registers`, `disassemble`,
     `read_memory`) or direct static analysis rather than repeating blind searches.
   - When calling `aci_probe_stdin`, include both target and failure/exit addresses
     in `addresses` and set `append_newline: true` for line-buffered readers so the
     probe stops promptly instead of timing out.
4. **Use compact declarative seeds (never synthesize large literal `seed_hex` buffers)**:
   - For fixed-size binary inputs, pass `input_length: N` (defaults to
     `fill_byte: 0` = binary zeros, `append_newline: false`).
   - For line-buffered ASCII/text inputs, pass `input_length: N`,
     `fill_byte: 65`, `append_newline: true` (or a short `seed_utf8`).
   - For a known header/prefix plus zero padding, pass a short `seed_hex` or
     `seed_utf8` together with `input_length: N` (auto-padded with `fill_byte`),
     or use `seed_patches: [{"offset": ..., "value": ...}]`.
   - Avoid writing long hex strings in tool arguments — it wastes tokens,
     invites byte-count mistakes, and can stall generation.
5. **Resume from partial progress without copying hex**: if
   `aci_concolic_search` returns `reached: false` after meaningful progress,
   inspect `stop_reason`, `best_constraint_depth`, `stats.unique_edges`, and
   `best_constraints`. Resume directly from the best discovered input by passing
   `use_last_best: true` (adjusting `input_length`, `avoid_addresses`,
   `max_iterations`, or `time_budget_s`) instead of copying `best_input_hex`.
6. **Inspect or verify with `aci_probe_stdin` and base primitives**: use
   `aci_probe_stdin` to test a concrete/symbolic seed (or `use_last_best: true`)
   once and inspect `matched_address`, `state`, newest `constraints`, and optional
   `registers` / `disassembly` in a single call. On success, `aci_concolic_search`
   leaves the session paused at `matched_address` so base primitives
   (`get_registers`, `disassemble`, etc.) can inspect state immediately.

## Added `aci_*` Tools

### `aci_concolic_search`

Bounded iterative concolic frontier search over `AnalysisSession`.

- **Required arguments**:
  - `target` (`string`): path to target executable.
  - `target_addresses` (`string[]`, non-empty): hex goal addresses to reach.
- **Optional arguments**:
  - `avoid_addresses` (`string[]`): hex addresses where execution stops early to
    flip constraints (e.g., failure/exit paths).
  - `args` (`string[]`), `cwd` (`string`): target launch arguments / cwd.
  - `input_length` (`int`, default `32`, max `4096`), `fill_byte` (`int`,
    default `0`, `0..255`), `append_newline` (`bool`, default `false`):
    declarative seed buffer generator. Generates `input_length` bytes filled
    with `fill_byte` (`0x00` by default); when combined with `seed_hex`,
    `seed_utf8`, or `use_last_best`, pads with `fill_byte` or truncates to
    exact `input_length`.
  - `seed_hex` (`string`), `seed_utf8` (`string`), `seed_patches`
    (`[{offset, value}]`), `use_last_best` (`bool`, default `false`): concise
    seed overrides or session-cached resume without writing large hex buffers.
  - `max_iterations` (`int`, default `96`, cap `240`), `max_solves` (`int`,
    default `192`, cap `480`), `max_flips_per_run` (`int`, default `3`, cap `8`),
    `constraint_limit` (`int`, default `128`, cap `256`), `step_timeout` (`float`,
    default `5.0`, cap `30.0`), `time_budget_s` (`float`, default `90.0`, cap
    `180.0`).
- **Return shape**:
  - On success: `{"ok": true, "reached": true, "matched_address": "0x...", "input_hex": "...", "input_utf8": "...", "input_length": N, "state": {...}, "stats": {...}}`.
  - On budget/frontier exhaustion: `{"ok": true, "reached": false, "stop_reason": "...", "best_input_hex": "...", "best_input_utf8": "...", "best_constraint_depth": N, "best_constraints": [...], "state": {...}, "stats": {...}}`.

### `aci_probe_stdin`

Single-run symbolic or concrete probe combining `start`, `write_stdin`,
`break_at_addresses`, `get_state`, `recent_path_constraints`, and optional
`get_registers` / `disassemble`. Reports `app_constraint_count`,
`library_constraint_count`, `filtered_duplicate_labels`, and
`filtered_tautology_constraints` alongside the filtered newest `constraints`.

- **Required arguments**: `target` (`string`), `addresses` (`string[]`, non-empty).
- **Optional arguments**: `args`, `cwd`, `input_length`, `fill_byte`,
  `append_newline`, `seed_hex`, `seed_utf8`, `seed_patches`, `use_last_best`,
  `symbolic` (default `true`), `timeout` (default `5.0`), `constraint_limit`
  (default `128`), `include_registers` (default `false`), `disassemble_count`
  (default `0`, max `64`).

## Extension contract (`aci_interface/__init__.py`)

Candidate bundles may add deterministic MCP extension tools over the existing
`AnalysisSession` API while preserving all base Dynamiq MCP tools:

- `mcp_tools() -> list[dict[str, Any]]`: returns tool specs with keys `name`
  (must start with `aci_`), `description`, and JSON Schema `inputSchema`.
- `call_tool(name: str, arguments: dict[str, Any], session: AnalysisSession) -> dict[str, Any]`:
  executes the named `aci_*` tool using only `session` methods and safe pure-Python
  stdlib modules (`time`, `heapq`, `collections`, `json`, `struct`, `re`, `math`,
  `typing`, `dataclasses`, `binascii`). Forbidden imports: `os`, `sys`, `subprocess`,
  `socket`, `urllib`, `requests`, `http`, `pathlib`, `ctypes`, `multiprocessing`,
  `shutil`.

### Key `AnalysisSession` methods & return shapes

Every `AnalysisSession` method returns a response envelope dict:
`{"ok": True, "command": "<name>", "result": {...}, "state": {...}}` —
payload fields (such as `matched`, `matched_address`, `constraints`, `status`,
`assignments`) live inside `response["result"]`.

- `session.start(target: str, args: list[str] | None = None, cwd: str | None = None) -> dict`
- `session.write_stdin(data: bytes | str, symbolic: bool = False) -> dict`
- `session.break_at_addresses(addresses: list[str], timeout: float = 5.0) -> dict`
- `session.recent_path_constraints(limit: int = 16) -> dict`
- `session.solve_path_constraint(label: str, negate: bool = True) -> dict`
- `session.get_state() -> dict`, `session.get_registers() -> dict`,
  `session.disassemble(address: str, count: int = 16) -> dict`,
  `session.close() -> dict`.

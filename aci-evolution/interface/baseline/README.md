# Baseline interface bundle

This bundle adds no extension tools. The baseline surface is the current
Dynamiq MCP catalog plus the approved playbook and scripting documentation that
`prepare-task` copies into the solver workspace's `docs/` directory (from
`dynamiq/skills/dynamiq-mcp/SKILL.md` with its `references/`, and
`dynamiq/skills/dynamiq-scripting/SKILL.md`; see
`aci_evolution/runner/workspace.py`). This bundle directory itself has no
`docs/` folder.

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
  - Starts/restarts target paused at entry (uses configured SymFit binary automatically).
- `session.write_stdin(data: bytes | str, symbolic: bool = False) -> dict`
  - Queues raw bytes onto guest stdin; pass `symbolic=True` to taint stdin bytes for SymFit.
- `session.break_at_addresses(addresses: list[str], timeout: float = 5.0) -> dict`
  - Continues until any hex address is hit (`result["matched"] == True`, `result["matched_address"]`).
  - Raises `InvalidStateError` if the target stops/exits before hitting any address, or
    `SessionTimeoutError` if `timeout` elapses — catch `Exception` when probing and inspect
    `session.get_state()` / `session.recent_path_constraints()` afterwards.
- `session.recent_path_constraints(limit: int = 16) -> dict`
  - Returns `result["constraints"]` ordered **newest-first** (`constraints[0]` is the most
    recent branch before stop/abort). Each item includes `label` (str), `pc` (hex str),
    `taken` (bool), and `expression` (str).
- `session.solve_path_constraint(label: str, negate: bool = True) -> dict`
  - Returns `result["status"]` (`"sat"` / `"unsat"` / `"unknown"`) and
    `result["assignments"]`: list of `{"offset": "0x...", "value": int}` byte patches.
- `session.get_state() -> dict`, `session.get_registers() -> dict`,
  `session.disassemble(address: str, count: int = 16) -> dict`,
  `session.close() -> dict`.

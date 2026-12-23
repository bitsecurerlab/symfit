# Interactive Dynamic Analysis

Python runtime for interactive binary analysis with instrumented SymFit
user-mode and system-mode backends. User mode uses IA/RPC; system mode uses
IA/RPC for inspection and QMP for VM lifecycle and monitor operations.

This project is analysis-first: it focuses on controllable execution plus structured state/event inspection for human and LLM workflows.

## Repository Contents

- runtime implementation in `src/dynamiq/` (high-level MCP workflows in
  `src/dynamiq/workflows/`)
- tests in `tests/`
- runnable examples in `examples/`
- helper scripts in `scripts/` (`build_qemu_toolchain.sh`, `run_mcp_server.sh`)
- live backend contract in `docs/live_backend_contract.md`
- historical phase-1 design and plan in `docs/archive/`
- agent skills in `skills/`:
  - `skills/dynamiq-mcp/SKILL.md` - MCP tool guidance (with per-category
    references)
  - `skills/dynamiq-scripting/SKILL.md` - Python `ScriptSession` scripting API
  - `skills/symfit-field-notes/SKILL.md` - operational gotchas

## Quick Setup

Requirements:

- Python 3.10+
- `gcc` for tests that compile target binaries
- instrumented SymFit binaries for live IA/RPC tests; stock QEMU can run basic
  emulation demos but does not provide the SymFit RPC endpoint

From the monorepo root, enter `dynamiq/`, then create a local environment:

```bash
cd dynamiq
python3 -m venv .venv
. .venv/bin/activate
.venv/bin/python -m pip install -e '.[dev]'
```

If you are running repo-local scripts without installing dynamiq into the
active environment, use `PYTHONPATH=src` from `dynamiq/`:

```bash
cd dynamiq
PYTHONPATH=src .venv/bin/python your_script.py
```

### Build Instrumented Runtime Binaries

From `dynamiq/`, the helper builds the two default x86 user-mode runtimes:

```bash
./scripts/build_qemu_toolchain.sh
```

In the merged SymFit tree this defaults to the monorepo root as the SymFit
source, reuses `../build/symfit` artifacts when they already exist, and leaves
the runtime binaries at the paths dynamiq auto-detects:

- `../build/symfit/x86_64-linux-user/symfit-x86_64`
- `../build/symfit/i386-linux-user/symfit-i386`

Common overrides:

```bash
./scripts/build_qemu_toolchain.sh \
  --symfit-src /path/to/symfit-monorepo \
  --symsan-build /path/to/symfit-monorepo/build/symsan \
  --build-dir /path/to/symfit-monorepo/build \
  --clean
```

For AArch64 and system-mode targets, use `./build.sh` from the monorepo root.
Its default target list is documented in the [root README](../README.md#building-symfit).

## Tests

Run the default test suite:

```bash
PYTHONPATH=src .venv/bin/pytest -q
```

### Live QEMU Integration Tests (opt-in)

Live tests are marked `live_qemu` and require a real backend/instrumentation environment.

For `qemu-user` live tests, set:

- `RUN_LIVE_QEMU=1`
- `IA_LIVE_RPC_SOCKET`
- `IA_LIVE_TARGET`

Optional:

- `IA_LIVE_EVENT_SOCKET` (a separate event sidecar, if used)
- `IA_LIVE_QMP_SOCKET`
- `IA_LIVE_ARGS`
- `IA_LIVE_CWD`
- `IA_LIVE_LAUNCH=1`
- `IA_LIVE_QEMU_USER_PATH`
- `IA_LIVE_QEMU_ARGS`

Then run:

```bash
PYTHONPATH=src .venv/bin/pytest -q -m live_qemu
```

`IA_LIVE_LAUNCH=1` tells the backend to launch `qemu-user` using the runtime launch contract. If unset, tests assume endpoints already exist.

For a self-contained local run from `dynamiq/` after building SymFit:

```bash
RUN_LIVE_QEMU=1 IA_LIVE_LAUNCH=1 \
IA_LIVE_RPC_SOCKET=/tmp/symfit-live-tests.sock \
IA_LIVE_TARGET=/bin/sleep IA_LIVE_ARGS=30 \
IA_LIVE_QEMU_USER_PATH="$PWD/../build/symfit/x86_64-linux-user/symfit-x86_64" \
.venv/bin/python -m pytest -q -rs tests/test_live_qemu_integration.py \
  tests/test_live_qemu_regressions.py tests/test_live_qemu_stdin_roundtrip.py \
  tests/test_live_solve_for.py
```

Some live tests create their own targets and sockets; the shared `IA_LIVE_*`
settings above are required by `test_live_qemu_integration.py`.

System-mode live tests launch an instrumented `qemu-system` VM through
`ScriptSession.system(...)` and use QMP plus `IA_RPC_SOCKET` for control.
Set `RUN_LIVE_QEMU=1`. Binary-path overrides are test-specific:

- `IA_LIVE_QEMU_SYSTEM_X86_64_PATH` is used by `test_live_qemu_system.py`.
- `DYNAMIQ_SYMFIT_SYSTEM_PATH` is used by `test_live_system_backend.py` and the
  Alpine boot test. Set both variables to the same binary when overriding
  discovery for the whole system-mode test set.

Run the system and SMP regression checks separately from image-based boot tests:

```bash
RUN_LIVE_QEMU=1 .venv/bin/python -m pytest -q -rs \
  tests/test_live_system_backend.py tests/test_live_qemu_system.py \
  tests/test_qemu_system_smp.py tests/test_qmp_client.py
```

The SMP cases launch 2 and 4 vCPUs, assert distinct CPU identities and threads,
select every CPU, verify independent register values, and exercise VM-wide
resume/pause. They do not skip because the default fixture uses one CPU.
These checks do not establish concurrency safety for all symbolic workloads.
The snapshot fixture also needs `qemu-img` in the SymFit build directory and
creates a temporary writable qcow2 disk.

For multi-CPU system sessions, `session._backend.set_current_cpu(index)` selects
an existing CPU while the VM is paused. Dynamiq carries the selection into
subsequent HMP commands and uses the `select_cpu` IA/RPC capability for register,
memory, and stepping context. Run control remains VM-wide; `stop_cpu(index)` and
`cont_cpu(index)` reject per-CPU requests. Re-select after a stop if a particular
CPU is needed for inspection.

The Alpine Linux boot test uses the pinned Alpine virt ISO
`alpine-virt-3.19.0-x86_64.iso`. If the ISO is not present, the test downloads
it from Alpine's v3.19 release CDN and verifies the sibling `.sha256` file.
Downloaded images are cached under `dynamiq/tests/fixtures/` and ignored by git.

Optional Alpine test overrides:

- `DYNAMIQ_ALPINE_ISO=/path/to/alpine.iso`
- `DYNAMIQ_TEST_FIXTURE_DIR=/path/to/cache`
- `DYNAMIQ_ALPINE_ISO_URL=https://.../alpine-virt-3.19.0-x86_64.iso`
- `DYNAMIQ_ALPINE_ISO_SHA256_URL=https://.../alpine-virt-3.19.0-x86_64.iso.sha256`

System-mode sessions can read guest physical memory by passing
`address_space="physical"` to `read_memory`, for example:

```python
with ScriptSession.system(
    qemu_args=["-machine", "pc", "-display", "none", "-S"],
    arch="x86_64",
) as session:
    boot = session.read_memory("0x7c00", 4, address_space="physical")
```

## Demos

### End-to-end local demo

```bash
PYTHONPATH=src .venv/bin/python examples/demo_live_session.py
```

This demo will:

1. compile `examples/sample_target.c`
2. start `examples/instrumentation_sidecar.py`
3. launch the target through the runtime with `qemu-user`
4. run a short analysis session

### Real QEMU RPC slice (M1)

```bash
PYTHONPATH=src .venv/bin/python examples/demo_qemu_rpc_m1.py
```

This path expects an IA/RPC-capable runtime binary, typically from
`../build/symfit/x86_64-linux-user/symfit-x86_64`, and exercises:

1. `query_status`
2. `get_registers`
3. `advance(mode="bb", count=1)`
4. `disassemble(...)` from live runtime `rip`
5. `advance(mode="insn", count=1)` for fine-grained motion
6. `read_memory`

## MCP Server (stdio)

The repo includes an MCP server for external coding agents and platforms.

Start it with the installed console script:

```bash
dynamiq-mcp-server
```

For repo-local use without installing the console script:

```bash
PYTHONPATH=src .venv/bin/python -m dynamiq.mcp_server
```

`scripts/run_mcp_server.sh` wraps the repo-local command (it prefers
`.venv/bin/python` when present) and is what the monorepo `.mcp.json` launches.
All three accept `--profile` and `--categories` (see below).

In operator-managed deployments, launch the MCP server with the correct
instrumented runtime for the target class. Runtime selection is an environment
decision made by the launcher, not something delegated to the model.

### Supported MCP methods

- `initialize` (advertises `capabilities.tools.listChanged: true`)
- `tools/list`
- `tools/call`
- emits `notifications/tools/list_changed` after `enable_tools`

### Tool categories and profiles

Tools are grouped into five disjoint categories (source of truth:
`MCP_TOOL_CATEGORIES` in `src/dynamiq/mcp_server.py`):

| Category | Tools |
|---|---|
| `workflows` (2) | `concolic_search`, `probe_target` |
| `debug` (12) | `start`, `close`, `state`, `advance`, `bp_add`, `send_bytes`, `close_stdin`, `regs`, `mem`, `mem_write`, `disasm`, `bt` |
| `debug_extra` (16) | `bp_del`, `bp_list`, `bp_clear`, `watch`, `watch_clear`, `send_line`, `send_file`, `send_bytes_advance`, `send_line_advance`, `stdout`, `stderr`, `maps`, `syms`, `mem_search`, `pause`, `caps` |
| `symbolic` (7) | `symbolize_mem`, `symbolize_reg`, `expr`, `recent_path_constraints`, `path_constraint_closure`, `solve_path_constraint`, `constraint_pc_filter` |
| `system` (9) | `start_system`, `probe_kernel`, `kernel_concolic_search`, `snapshot_save`, `snapshot_load`, `trace_start`, `trace_stop`, `trace_status`, `trace_get` |

Profiles select categories:

| Profile | Categories | Tools exposed |
|---|---|---|
| `core` (default) | `workflows`, `debug` | 14 + `enable_tools` = 15 |
| `workflows` | `workflows` | 2 + `enable_tools` = 3 |
| `full` | all five | 46 |
| `primitives` | `debug`, `debug_extra`, `symbolic`, `system` | 42 (drops all workflow tools, including `probe_kernel` and `kernel_concolic_search`) |

Whenever only some categories are active (and the profile is not
`primitives`), the server also exposes `enable_tools`. Agents call
`enable_tools {"categories": ["debug_extra" | "symbolic" | "system" | "workflows" | "all"]}`
to unlock more tools mid-session without restarting the server.

Server configuration:

| Setting | Meaning |
|---|---|
| `--profile <name>` / `DYNAMIQ_MCP_PROFILE` | Tool profile (default `core`). |
| `--categories a,b` / `DYNAMIQ_MCP_CATEGORIES` | Explicit comma-separated category list; overrides the profile. |
| `DYNAMIQ_MCP_PRIMITIVES_ONLY=1` | Drop all workflow tools (`concolic_search`, `probe_target`, `probe_kernel`, `kernel_concolic_search`); equivalent to `primitives` unless categories are given. |
| `DYNAMIQ_MCP_QEMU_USER_PATH` | Default instrumented `qemu-user` runtime for `start` and workflow tools (workflows also honor `DYNAMIQ_QEMU_USER`). |
| `DYNAMIQ_MCP_MAX_ADVANCE_TIMEOUT` | Upper bound in seconds for a single `advance` slice (default `20`). |
| `DYNAMIQ_MCP_RPC_TIMEOUT` | IA/RPC request timeout in seconds (default `30`). |
| `DYNAMIQ_DEBUG_MCP=1` | Append request debugging to `/tmp/dynamiq-mcp-debug.log`. |

Example MCP client entry exposing every tool:

```json
{
  "mcpServers": {
    "dynamiq": {
      "command": "/path/to/symfit/dynamiq/scripts/run_mcp_server.sh",
      "args": ["--profile", "full"]
    }
  }
}
```

Agent-facing usage guidance for each category lives in
[skills/dynamiq-mcp/SKILL.md](skills/dynamiq-mcp/SKILL.md) and its
`references/` guides.

### Symbolic summaries and solving

`state` is the main summary view for agents. After you call `regs` or
`recent_path_constraints` (`symbolic` category), it also surfaces cached
symbolic summaries:
- `state.result.symbolic_registers`
- `state.result.recent_symbolic_pcs`

`regs` and `mem` still expose the full detailed symbolic metadata when the backend provides it:
- `regs.result.symbolic_registers`
- `mem.result.symbolic_bytes`

Use `symbolize_mem` and `symbolize_reg` to inject symbolic state into the current paused execution.
Use `expr` to render the symbolic expression for a specific non-zero label discovered through `regs` or `mem`.
For stdin-driven input, prefer the built-in queued stdin flow: `send_bytes`, `send_line`, and `send_file` now accept `symbolic: true`. When the runtime supports `queue_stdin_chunk`, dynamiq records each stdin write as an ordered concrete or symbolic chunk and SymFit applies symbolic labels automatically when the guest later consumes those bytes through stdin syscalls.
Use the older manual breakpoint-plus-`symbolize_mem` workflow only when the data source is not stdin, or when you need to symbolize some derived buffer instead of the original stdin stream.

For symbolic path reasoning in the scripting API, use:
- `session.get_state()` first to inspect `state["recent_symbolic_pcs"]` and `state["symbolic_registers"]`
- `session.recent_path_constraints(limit=...)` to discover recent path-condition labels, whether each branch was taken, and to refresh `recent_symbolic_pcs`
- `session.path_constraint_closure(label)` to inspect the chosen path-condition plus the nested earlier constraints it depends on, including their `taken` directions
- `session.solve_path_constraint(label, negate=True)` to ask Z3 for concrete byte assignments for the opposite branch

Typical flow:
```python
state = session.get_state()["state"]
latest = state["recent_symbolic_pcs"][0]
label = latest["label"]
recent = session.recent_path_constraints(limit=8)
expr = session.get_symbolic_expression(label)
closure = session.path_constraint_closure(label)
model = session.solve_path_constraint(label, negate=True)
```

Solver results may include diagnostic assumptions from the underlying concolic
engine. Prefer `solve_for` when you need a reachability answer: it treats solver
models as candidates and trusts only the replay result.

For verified target-PC reachability, use `dynamiq.script_helpers.solve_for`
with a replay adapter. The solver only proposes byte assignments; the adapter
owns harness-specific replay such as patching a seed file, launching FFmpeg,
driving WAIT markers, closing stdin, and checking whether the requested PC was
actually hit.

`solve_for` tries the latest path constraints first. If the adapter's replay
verdict returns more `candidates`, it keeps exploring those breadth-first up to
`max_replays`, so fast harnesses can do more than one branch flip.

```python
from dynamiq.script_helpers import BytesReplayAdapter, solve_for

def run_candidate(candidate: bytes, target_pc: str, timeout: float) -> dict:
    # Write candidate to the harness input, launch/drive the target, and return
    # {"reached": True} only when target_pc is verified.
    ...

replay = BytesReplayAdapter(seed=seed_jp2_bytes, runner=run_candidate)
result = solve_for(session, "0x4218b6faf0", replay, limit=16, max_replays=128)
```

### MCP quickstart for interactive stdin/stdout

For most reachability questions, start with the default-profile workflow tools:
`probe_target` (run once and report whether addresses were hit) and
`concolic_search` (automated directed or coverage-guided concolic search). The
manual flow below drives a session step by step.

Use this order for interactive programs:

1. `start`
2. `advance` with `{"mode":"continue"}`
3. one or more `send_bytes` (call `close_stdin` when the target reads until EOF)
4. inspect with `state`, `regs`, `mem`, `bt`

`start`, `advance`, `send_bytes`, `close_stdin`, `state`, and `bt` are in the
default `core` profile. The `send_line`, `send_file`, `stdout`, and `stderr`
examples below need `debug_extra`, and `trace_*` needs `system`: call
`enable_tools {"categories":["debug_extra","system"]}` first, or launch with
`--profile full`.

Example `tools/call` arguments:

- `start`
```json
{
  "target": "/path/to/target_binary",
  "cwd": "/path/to/workdir"
}
```

- `advance`
```json
{
  "mode": "continue",
  "timeout": 5.0
}
```

- `send_bytes` (required `data`)
```json
{
  "data": "1\\n"
}
```

- `send_bytes` with symbolic stdin queueing
```json
{
  "data": "AAAA",
  "symbolic": true
}
```

- `send_bytes` (raw bytes via hex)
```json
{
  "data_hex": "040000000680ffffffffffff"
}
```

- `send_line` (optional `line`, appends `\n`)
```json
{
  "line": "1"
}
```

- `send_line` with symbolic stdin queueing
```json
{
  "line": "AAAA",
  "symbolic": true
}
```

- `send_file` (required `path`, streams raw file bytes)
```json
{
  "path": "/tmp/pov_input.txt",
  "append_newline": true
}
```

- `send_file` with symbolic stdin queueing
```json
{
  "path": "/tmp/pov_input.txt",
  "append_newline": true,
  "symbolic": true
}
```

- `stdout` / `stderr`
```json
{
  "max_chars": 4096,
  "wait_ms": 150
}
```

- `bt` (best-effort stack backtrace)
```json
{
  "max_frames": 16
}
```

- `trace_start` (SymFit RPC backend)
```json
{
  "event_types": ["basic_block"]
}
```

- `trace_get`
```json
{
  "limit": 100,
  "since_start": true
}
```

`stdout` and `stderr` return `data`, `cursor`, and `eof`. The server tracks cursors internally, so repeated calls return only new output by default.

`bt` returns a gdb-like backtrace using current registers plus frame-pointer unwinding. It is best-effort and may be shallow if frame pointers are omitted or stack metadata is unavailable.

With the SymFit backend, tracing is started over RPC. The backend creates and
returns the trace artifact path, and `trace_get` consumes that artifact through
the backend adapter.

### MCP launch options for custom roots

`start` accepts `qemu_user_path`, `qemu_args`, and `env` for targets that need a
custom loader root:

```json
{
  "target": "/mnt/f/ffmpeg-cve-2025-9951/android_root/lib64/toybox",
  "args": ["echo", "test"],
  "cwd": "/mnt/f/ffmpeg-cve-2025-9951/android_root",
  "qemu_user_path": "/path/to/symfit/build/symfit/aarch64-linux-user/symfit-aarch64",
  "qemu_args": ["-L", "."],
  "env": {
    "QEMU_LD_PREFIX": ".",
    "LD_LIBRARY_PATH": "./lib64"
  }
}
```

### MCP troubleshooting

- `send_bytes` appears stuck:
  Call includes neither `data` nor `data_hex`. Send `{"data":"...\\n"}` for text or `{"data_hex":"..."}` for raw bytes.
- `advance` returns timeout:
  A run-control timeout does not stop the guest or retry execution. The backend
  reconnects the RPC channel and makes one best-effort status query. Read
  `stdout`/`stderr` and check `state`; if resync also timed out, the cached state
  remains running. Choose an explicit retry only after checking progress.
- Session is `idle` and target is not running:
  Use `start` (defaults to launch mode), then `advance {"mode":"continue"}`.
- Trace start rejects unsupported filters:
  Dynamiq's SymFit backends support only basic-block tracing. User mode rejects
  other `event_types` and address-range filters; system mode ignores them. (The
  user-mode runtime advertises `trace_branch`, but Dynamiq does not expose it
  yet.)
- A tool returns "unknown tool":
  It is probably in a category that is not enabled. Call `enable_tools` with the
  category from the table above, or restart with `--profile full`.
- Large multiline payloads fail in tool UI:
  Use `send_file` (preferred) or split into multiple `send_bytes` calls.

## Reference Docs

- [docs/live_backend_contract.md](docs/live_backend_contract.md)
- [skills/dynamiq-mcp/SKILL.md](skills/dynamiq-mcp/SKILL.md)
- [skills/dynamiq-scripting/SKILL.md](skills/dynamiq-scripting/SKILL.md)
- [skills/symfit-field-notes/SKILL.md](skills/symfit-field-notes/SKILL.md)
- [../docs/interactive_scripting_contract.md](../docs/interactive_scripting_contract.md)
- Historical phase-1 documents: [docs/archive/design.md](docs/archive/design.md),
  [docs/archive/project_plan.md](docs/archive/project_plan.md)

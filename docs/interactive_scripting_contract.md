# SymFit Interactive + Scripting Contract

This document defines the backend contract used to integrate SymFit with
interactive analysis runtimes (for example `dynamiq`).

The design goal is one backend surface that supports:

- low-latency interactive debugging/inspection
- scripted automation

## Scope

This contract targets the same direct IA/RPC surface in Linux user-mode
(`*-linux-user`) and system-mode (`*-softmmu`) SymFit binaries. System-mode
launches may still use QMP for VM lifecycle control, but interactive
inspection methods such as register reads, memory reads, symbolization, and
path-constraint retrieval are exposed through `IA_RPC_SOCKET`, not tunneled
through QMP.

Transports:

- RPC channel: newline-delimited JSON over Unix socket

Environment variables:

- `IA_RPC_SOCKET`: Unix socket path for RPC server

## Protocol Versioning

- `protocol_version = 1`: interactive core methods

Servers SHOULD expose a `capabilities` method with:

- `protocol_version` (integer)
- `capabilities` object of boolean feature flags

Clients MUST:

- reject unknown major protocol versions
- gate calls by capability flags

## Common RPC Envelope

Request:

```json
{"id":1,"method":"get_registers","params":{"names":["rip","rax"]}}
```

Success response:

```json
{"id":1,"ok":true,"result":{"registers":{"rip":"0x401000","rax":"0x1"}}}
```

Error response:

```json
{"id":1,"ok":false,"error":{"code":"unknown_method","message":"..."}}
```

Notes:

- `id` must be an integer
- addresses are encoded as hex strings such as `0x401000`
- requests are processed synchronously
- the backend currently handles one client connection at a time

## Session Lifecycle

When `IA_RPC_SOCKET` is set, the backend creates the Unix socket during process
startup and enters the interactive state machine.

Current v1 behavior:

- the backend starts in `paused` state
- clients should wait for the Unix socket to appear before issuing RPCs
- `query_status` reports one of: `idle`, `running`, `paused`, `exited`
- in Linux user mode, normal `exit`/`exit_group` and fatal synchronous crash delivery pause first when
  IA/RPC is active, so clients can inspect registers, memory, path constraints,
  and backtrace-relevant state before teardown
- while such a terminal pause is active, `query_status.status` remains `paused`
  and `pending_termination: true` describes the queued terminal condition
- `resume` finalizes a pending terminal condition
- user-mode `close` acknowledges the request before releasing a pending terminal
  condition; system-mode `close` requests VM shutdown and does not require a
  user-mode terminal pause
- `exit_code` is reported when available in the `query_status` result

## Core Interactive Methods (v1)

Common interactive methods (availability is advertised by `capabilities`):

- `capabilities`
- `query_status`
- `resume`
- `pause`
- `get_registers` (aliases in system mode: `read_registers`, `read_register`)
- `read_memory` (system-mode alias: `read_mem`)
- `write_memory` (system-mode alias: `write_mem`)
- `disassemble` (requires Capstone; `build.sh` enables it)

User-mode-only inspection methods:

- `list_memory_maps`

Additional capability-gated methods:

- `single_step`
- `resume_until_address`
- `resume_until_basic_block`
- `resume_until_any_address`
- `set_breakpoints` (both modes) and `list_breakpoints` (system mode)
- `set_watchpoints`
- `select_cpu` (system mode)
- `set_registers` (system mode; aliases `write_registers`, `write_register`)
- `take_snapshot` and `restore_snapshot` (system mode)
- `close`
- `read_symbolic_memory`
- `symbolize_memory` and `symbolize_register`
- `get_symbolic_expression`
- `get_path_constraints`
- `get_recent_path_constraints`
- `get_path_constraint_smt2` and `get_path_constraint_evaluated`
- `solve_path_constraint`
- `query_value_range`
- `query_value_eq`
- `begin_value_query_capture`
- `begin_value_solver_capture`
- `export_value_solver`
- `get_indirect_edges`
- `set_constraint_pc_filter`, `get_constraint_pc_filter`,
  `clear_constraint_pc_filter` (system mode)
- `queue_stdin_chunk` (user mode)
- `start_trace`
- `stop_trace`

## Method Semantics

### Mode-specific capabilities

| Feature | Linux user mode | System mode |
| --- | --- | --- |
| Register/memory inspection and symbolization | Supported on implemented architectures | Supported on implemented architectures |
| CPU selection (`select_cpu`) | Not advertised | Paused vCPU selection |
| Memory maps | Supported | Not advertised |
| Disassembly | Supported with Capstone | Supported with Capstone |
| Persistent breakpoints (`set_breakpoints`) | Supported (address list) | Supported, up to 256, with optional `root` / `privilege` conditions |
| Watchpoints (`set_watchpoints`) | Supported | Supported |
| `symbolize_memory` size limit | 4096 bytes | 65536 bytes (`max_symbolize_bytes`) |
| Constraint PC filter | Not advertised | Supported |
| Indirect edges / branch calling context | Supported | Supported (softmmu records edges only while symbolic instrumentation is active) |
| Physical memory (`address_space="physical"`) | Not supported | Supported |
| Symbolic stdin chunks | Supported | Not advertised |
| Snapshots | Not advertised | Requires a snapshot-capable VM configuration |
| Basic-block tracing | Supported | Supported |
| Branch tracing (`trace_branch`) | Advertised | Not advertised |

Always query the actual binary: optional solver functions and architecture
support determine the advertised flags. The protocol version does not imply
that every feature is present.

### `capabilities`

Returns:

- `protocol_version` as an integer
- `capabilities` as a boolean feature map

### `query_status`

Returns:

- `status`: `idle`, `running`, `paused`, or `exited`
- `exit_code`: optional integer when known, including a user-mode terminal pause
- `pending_termination`: boolean indicating that exit or fatal crash delivery has
  been converted into an inspectable pause
- `termination_kind`: optional string: `exit`, `exit_group`, or `signal`
- `termination_signal`: optional integer when `termination_kind == "signal"`
- `termination_si_code`: optional integer when `termination_kind == "signal"`
- `termination_fault_address`: optional hex string when `termination_kind == "signal"`
- `pending_stdin_bytes`: queued stdin bytes not yet consumed by the guest
- `pending_symbolic_stdin_bytes`: queued symbolic stdin bytes not yet consumed

The `pending_termination`, termination-detail, and pending-stdin fields above
are user-mode lifecycle/input fields. System mode uses VM stop/shutdown semantics.

### `resume`

Resumes execution from a paused state.

Returns:

- an empty result object on success

### `pause`

Requests that a running target stop at the next safe pause point.

Returns:

- `status`: typically `paused` or `exited`

### `close`

Behavior:

- in user mode, valid during a terminal pause (`pending_termination: true`);
  flushes the acknowledgement before finalizing the queued termination
- in system mode, requests VM shutdown; it is not limited to terminal pauses

Returns:

- an empty result object on success

### `select_cpu` (system mode)

Requires the `select_cpu` capability and a paused VM. The selected vCPU becomes
the context for register, memory, and stepping operations. An invalid index
returns `invalid_params`; selection while running returns `invalid_state`.
Run control still starts or pauses the VM as a whole. A later stop can latch
the CPU that triggered it; select again while paused to inspect another CPU.

Request:

```json
{"id":2,"method":"select_cpu","params":{"cpu_index":1}}
```

Response:

```json
{"id":2,"ok":true,"result":{"cpu_index":1}}
```

Dynamiq also supplies `cpu-index` on subsequent QMP
`human-monitor-command` requests. Sending HMP `cpu 1` alone does not persist
selection across those temporary monitor instances.

### `get_registers`

Behavior:

- valid while paused
- if `names` is omitted, the architecture-specific default register set is returned
- unknown register names are ignored rather than rejected

Parameters:

- `names`: optional array of register names

Returns:

- `registers`: object mapping register names to hex strings

### `set_registers` (system mode)

Requires `write_registers` and a paused VM. Pass a nonempty `registers` object
mapping supported register names to hex strings. Operations use the selected
vCPU. General-purpose register writes clear that register's symbolic label.
The result contains `registers` for the values written and their `count`.

```json
{"id":3,"method":"set_registers","params":{"registers":{"rax":"0x1234"}}}
```

### `read_memory`

Behavior:

- valid while paused

Parameters:

- `address`: hex string
- `size`: integer from 0 to 4096 in user mode, 0 to 256 in system mode
- `address_space`: system-mode-only optional `"virtual"` (default) or `"physical"`

Returns:

- `address`: normalized hex string
- `size`: integer
- `bytes`: lowercase hex string

### `write_memory`

Behavior:

- valid while paused; available in both modes (`write_memory` capability)
- overwrites concrete guest bytes; it does not create symbolic labels

Parameters:

- `address`: hex string
- user mode: `bytes_hex` (or `bytes`), a hex string encoding 1 to 4096 bytes
- system mode: `data`, a hex string encoding 1 to 256 bytes, plus optional
  `address_space` (`"virtual"` or `"physical"`)

Returns:

- `address`, `size` (and `address_space` in system mode)

### `list_memory_maps`

Behavior:

- valid while paused
- user-mode only; derived from `/proc/self/maps`
- system mode advertises `list_memory_maps: false`

Returns:

- `regions`: array of region objects with `start`, `end`, `perm`, `offset`,
  `inode`, and optional `path`/`name`

### `single_step`

Behavior:

- valid while paused

Parameters:

- `count`: positive integer

Returns:

- `status`
- `count`
- `executed`
- `pc`

### `resume_until_address`

Behavior:

- valid while paused

Parameters:

- `address`: hex string

Returns:

- `status`
- `matched`: boolean
- `pc`
- `last_insn_pc`
- `matched_pc`

### `resume_until_any_address`

Behavior:

- valid while paused

Parameters:

- `addresses`: array of 1 to 64 hex strings

Returns:

- `status`
- `matched`: boolean
- `pc`
- `last_insn_pc`
- `matched_pc`

### `resume_until_basic_block`

Behavior:

- valid while paused

Parameters:

- `count`: positive integer

Returns:

- `status`
- `blocks_executed`
- `pc`

### `disassemble`

Behavior:

- valid while paused
- requires Capstone support in the backend build (`build.sh` passes
  `--enable-capstone=git`); builds without Capstone advertise
  `disassemble: false`
- supports x86 (16/32/64-bit) and AArch64 in system mode

Parameters:

- `address`: hex string
- `count`: integer from 1 to 64

Returns:

- `instructions`: array of objects with `address`, `size`, `bytes`, and `text`

### `get_symbolic_expression`

Behavior:

- valid while paused

Parameters:

- `label`: symbolic label encoded as a hex string

Returns:

- `label`: normalized label hex string
- `expression`: formatted symbolic expression string
- `op`: label op name
- `size`: label bit width or boolean width marker
- `left_label`, `right_label`, `op1`, `op2`: backend label metadata
- `load`: present when `op` is `Load`; includes `kind` and `byte_count`.
  `input_bytes` loads also include `first_input_offset`.
  `symbolic_address` loads include the address label, concrete address/value,
  and PC needed to reproduce the solver's concretized-load assumption.
  `unresolved` means the backend cannot safely classify the load; consumers
  must not infer solver semantics from the generic label fields.

### `get_path_constraints`

Behavior:

- valid while paused
- `label` must identify a recorded branch-condition label, including an LLVM
  `i1` conjunction/disjunction used directly as a condition
- returns the nested path-constraint closure associated with that root label
- the returned `constraints` list excludes the root label itself
- constraint ordering is deterministic but does not imply execution order

Parameters:

- `label`: branch-condition label encoded as a hex string

Returns:

- `root`: symbolic-label object for the requested branch-condition label
- `constraints`: array of symbolic-label objects for nested constraints
- `count`: number of nested constraints returned

### `solve_path_constraint`

Behavior:

- `label` must identify a branch-condition label, for example a root returned by
  `get_recent_path_constraints`; any other label is rejected
- `negate` selects the direction to solve for: with the default `true`, the solve
  targets the opposite of the branch's recorded direction; with `false`, it solves
  for the recorded direction
- requires the `solve_path_constraints` capability, which is unavailable when the
  active Symsan runtime does not provide path-constraint solving
- returned assignments are solver candidates; replay them and verify the intended
  path is reached before treating the result as a reachability proof
- a `conditional` result depends on concretized symbolic-load assumptions that
  must hold for the candidate to be valid

Parameters:

- `label`: branch-condition label encoded as a hex string
- `negate`: optional boolean, default `true`; when `true`, solve for the opposite
  of the recorded branch direction

Returns:

- `label`: normalized label hex string
- `root_taken`: the direction the branch took on the recorded path
- `desired_taken`: the direction solved for (`!root_taken` when `negate` is `true`)
- `negate`: echoes the requested direction flag
- `status`: `sat` when an assignment was found, otherwise `unsat`
- `soundness`: `sound`, or `conditional` when the solve relied on concretized loads
- `assignments`: array of the input-byte assignments that produce `desired_taken`,
  each with `offset`, `value`, and `value_hex`
- `assignment_count`: number of assignments returned
- `assumptions`: array of concretized symbolic-load assumptions the result depends
  on, each with `kind`, `load_label`, `addr_label`, `concrete_address`,
  `concrete_value`, `pc`, and `size`
- `assumption_count`: number of assumptions returned

### `query_value_range`

Behavior:

- `label` may be any *value* label (an out-of-bounds offset, length, or payload
  byte), not only a branch-condition label; this is the capability query that
  `solve_path_constraint` cannot express
- computes the unsigned minimum and maximum of the value expression and returns
  endpoint input witnesses plus four sampled candidates
- with `relaxation="auto"`, tries in order: full path and loads; path without
  branch-load equalities; target plus target-load constraints; target with
  observed loads concretized
- a successful singleton does not stop the search; its endpoints and assumption
  count remain in `relaxation_attempts`, and the first broader successful
  profile supplies replay candidates. If every successful profile is a
  singleton, the last successful profile is selected
- records every failed profile; if none succeeds, returns a complete seed-only
  result rather than turning solver inconsistency into an RPC failure
- requires the `query_value_range` capability, which is unavailable when the
  active Symsan runtime does not provide value-range querying
- a `conditional` result depends on concretized symbolic-load assumptions that
  must hold for the range to be valid; validate any capability number by
  concrete replay before trusting it

Parameters:

- `label`: value label encoded as a hex string
- `lo`: optional lower bound of the search window (integer or hex string),
  default `0`
- `hi`: optional upper bound of the search window (integer or hex string),
  default `0`, which means the value's full bit-width maximum
- `base`: optional value (integer or hex string) subtracted from the reported
  `min`/`max`, default `0`; pass the object base to get reach directly (e.g. an
  OOB offset relative to its allocation). Must be `<=` the true minimum.
- `relaxation`: `"auto"` (the default and active workflow policy)

Returns:

- `label`: normalized label hex string
- `status`: `complete`, including seed-only completion
- `selected_profile`: the first successful non-singleton profile, or the last
  successful singleton profile when no broader range is found
- `relaxation_attempts`: ordered success/failure records; successful attempts
  include `minimum`, `maximum`, and `assumption_count`
- `candidates`: observed seed, endpoint witnesses, and four samples; every
  assignment identifies its `symfit_input_N` symbol
- the seed candidate uses the recorded concrete input bytes, rather than an
  arbitrary satisfying model
- `min`, `max`: compatibility fields for the unsigned endpoints
- `min_hex`, `max_hex`: the same endpoints as hex strings
- `soundness`: `sound`, or `conditional` when the query relied on concretized loads
- `assumption_count`: number of concretized symbolic-load assumptions relied on

### `query_value_eq`

Behavior:

- targeting query: is there an input, consistent with the recorded path
  constraints, that makes the *value* label equal a concrete `target`? This is
  the composition question (`can these writes produce value T`) that pairs with
  `query_value_range`'s reach question
- `label` may be any value label, not only a branch-condition label
- requires the `query_value_eq` capability
- on `sat`, the returned assignments are the input bytes producing the target;
  replay them and verify before treating the result as a reachability proof
- an `unsat` constrained profile does not stop automatic relaxation; the first
  `sat` profile is selected, or the last completed `unsat` profile if none is
  satisfiable
- a `conditional` result depends on concretized symbolic-load assumptions
- solver failures use the same ordered automatic relaxation and are returned as
  structured attempts; they do not fail the RPC transport

Parameters:

- `label`: value label encoded as a hex string
- `target`: the concrete value to hit (integer or, for full 64-bit addresses, a
  hex string)
- `relaxation`: `"auto"` (default)

Returns:

- `label`: normalized label hex string
- `target`: normalized target hex string
- `status`: `complete`; `query_status` is `sat`, `unsat`, or `seed-only`
- `selected_profile`, `relaxation_attempts`, and `candidates` use the same
  schema as the range query
- `soundness`: `sound`, or `conditional` when the query relied on concretized loads
- `assignments`: on `sat`, the input-byte assignments producing `target`, each
  with `offset`, `value`, and `value_hex`
- `assignment_count`: number of assignments returned

### `begin_value_query_capture`

Clears recorded value-query path state and concrete input seeds before the
chosen seed path is executed. The backend must be paused. Solver-export
capture remains available as a debugging interface for archived workflows.

### `begin_value_solver_capture` and `export_value_solver`

These optional debugging/export interfaces are separate from automatic file
generation. `begin_value_solver_capture` clears recorded solver context while
paused. `export_value_solver` takes a value `label` and returns the target,
selected path context, concretized-load assumptions, and SMT2 representation.
Gate each method on its matching capability flag.

### `get_recent_path_constraints`

Behavior:

- returns recently observed symbolic path constraints from the current session
- entries are returned newest first
- a path constraint is recorded from the backend's symbolic condition handling
- system-mode entries include `exportable`: `true` identifies a retained
  solver root; `false` preserves an observed branch with incomplete solver
  context that must not be asserted as a retained path constraint
- user-mode entries do not currently include `exportable`; handle solver
  errors explicitly instead of assuming that every observed label is exportable

Parameters:

- `limit`: optional positive integer, default `16`; user mode accepts up to
  256, while system mode accepts larger limits for its retained history

Returns:

- `constraints`: array of symbolic-label objects with `pc` and `taken`;
  system mode also reports `exportable`
- `count`: number of entries returned
- `truncated`: whether older entries were omitted

### `queue_stdin_chunk`

Behavior:

- user-mode only; system mode advertises this capability as false
- records metadata for a pending stdin write
- does not itself write bytes into the target stdin pipe
- entries are consumed in order by successful `read(fd=0, ...)` syscalls
- concrete and symbolic chunks may be mixed in the same stdin stream
- only bytes consumed from symbolic chunks become symbolic in guest memory

Parameters:

- `size`: positive integer
- `symbolic`: optional boolean, default `false`

Returns:

- `size`: echoed queued chunk size
- `symbolic`: echoed symbolic mode
- `stream_offset`: symbolic stdin stream offset reserved for this chunk, or `0x0`
  for concrete chunks
- `pending_stdin_bytes`: total queued stdin bytes not yet consumed
- `pending_symbolic_stdin_bytes`: total queued symbolic stdin bytes not yet
  consumed

### `start_trace`

Behavior:

- starts backend-managed tracing for the current session
- the backend chooses the storage location and creates any temporary file it
  needs internally
- initial v1 scope is basic-block tracing

Parameters:

- `basic_block`: optional boolean, default `true`

Returns:

- `trace_active`: boolean
- `trace_kind`: string, for example `basic_block`
- `trace_file`: backend-created path for the trace artifact

### `stop_trace`

Behavior:

- stops the active trace session if one exists

Returns:

- `trace_active`: boolean
- `trace_kind`: optional string
- `trace_file`: optional path to the completed trace artifact

### `set_breakpoints` and `list_breakpoints`

Behavior:

- replaces the whole persistent breakpoint set; an empty list clears it
- breakpoints are armed in translated code and fire on any resume
  (`stop_reason: "breakpoint"` in `query_status`); resuming from the PC that
  just stopped does not immediately re-trap
- `list_breakpoints` (system mode) returns the current set

Parameters:

- `addresses`: array of hex strings (both modes), or
- `breakpoints` (system mode): array of objects with `address` and optional
  `root` (alias `cr3` / `ttbr0_el1`; page-aligned address-space root) and
  `privilege` (x86 CPL or AArch64 EL). System mode accepts up to 256 entries.

Returns:

- system mode: `breakpoints` (objects with `address`, optional `root` and
  `privilege`) and `count`
- user mode: `breakpoints`, `armed`, and `status`

Capabilities: system mode advertises `breakpoints` and
`breakpoint_conditions`. User mode implements `set_breakpoints` without a
separate capability flag.

### `set_watchpoints`

Parameters:

- `watchpoints`: array of objects with `address` (hex string), `size`
  (integer), and `mode` (`"read"` or `"write"`); an empty array clears them

Behavior:

- watchpoints persist until replaced and trap before the overlapping access;
  `query_status` then reports `stop_reason: "watchpoint"` and a `watchpoint`
  object (`mode`, `address`, `size`, `hit_address`, `hit_size`, `pc`)
- continuing executes the trapped access once without re-trapping

### `read_symbolic_memory`

Parameters: `address` (hex string) and `size` (integer).

Returns `address`, `size`, and `bytes`: per-byte objects carrying the symbolic
label (`"0x0"` for concrete bytes).

### `symbolize_memory` and `symbolize_register`

Behavior:

- valid while paused; marks guest bytes or a register symbolic in the current
  execution so later branches record path constraints
- `symbolize_memory` accepts up to 4096 bytes in user mode and up to 65536
  bytes in system mode (`max_symbolize_bytes` capability)

Parameters:

- `symbolize_memory`: `address` (hex string) and `size` (integer); system mode
  also accepts `include_bytes` (boolean)
- `symbolize_register`: `register` (name)

Returns:

- `symbolize_memory`: `address`, `size`, `base_offset` (map solver offsets back
  with `buf[offset - base_offset]`), and `bytes`. In system mode, results above
  256 bytes omit the per-byte list (`bytes_omitted: true`, `first_byte`).
- `symbolize_register`: `register`, `value`, `label`, `symbolic`, and
  `base_offset` in system mode

### `get_path_constraint_smt2` and `get_path_constraint_evaluated`

Parameters: a branch-condition `label` recorded by `get_recent_path_constraints`
and optional `negate` (boolean, default `true`) selecting whether to flip the
branch.

Returns SMT2 text for the constraint closure; `get_path_constraint_evaluated`
resolves concrete values into the expression. Labels without recorded branch
history return an error.

### `get_indirect_edges`

Returns `edges` (objects with `from`, `to`, and `kind`: `icall` or `ijmp`) and
`count`. Edges are recorded for x86-64 `call`/`jmp` through registers or memory
and AArch64 `BLR`/`BR`, deduplicated, up to 4096 unique edges. System mode
records edges only while symbolic instrumentation is active. Recent path
constraints also carry a calling-context hash when `branch_calling_context` is
advertised.

### Constraint PC filter (system mode)

- `set_constraint_pc_filter`: `ranges`, an array of `{start, end}` hex objects.
  Code in these ranges is excluded from taint propagation and path-constraint
  recording (a denylist). Returns `count`.
- `get_constraint_pc_filter`: returns `ranges` and `count`.
- `clear_constraint_pc_filter`: removes all ranges; returns `cleared: true`.

Do not exclude helpers that copy tainted data (for example `copy_from_user`),
or taint is lost.

### `take_snapshot` and `restore_snapshot` (system mode)

- `take_snapshot`: optional `name`; returns `snapshot_id`, `name`, `pc`, and
  `created_at`.
- `restore_snapshot`: `snapshot_id` (or `name`); returns `snapshot_id` and
  `status`.

Snapshots use QEMU `savevm`/`loadvm` and need a writable qcow2 drive attached
to the VM.

## Capability Flags

Current v1 capability flags include:

- `select_cpu` (system mode)
- `write_registers` (system mode)
- `write_memory` (both modes)
- `read_symbolic_memory`
- `watchpoints`
- `breakpoints` and `breakpoint_conditions` (system mode)
- `max_symbolize_bytes` (system mode; integer, currently 65536)
- `indirect_edges`
- `branch_calling_context`
- `trace_branch` (`true` in user mode, `false` in system mode)
- `trace_memory` and `trace_syscall` (currently `false`)
- `close`
- `take_snapshot`
- `restore_snapshot`
- `begin_value_solver_capture`
- `export_value_solver`
- `get_path_constraint_smt2`
- `get_path_constraint_evaluated`

- `pause_resume`
- `read_registers`
- `read_memory`
- `disassemble`
- `list_memory_maps`
- `run_until_any_address`
- `single_step`
- `run_until_address`
- `trace_basic_block`
- `read_symbolic_expression`
- `read_path_constraints`
- `read_recent_path_constraints`
- `solve_path_constraints`
- `query_value_range`
- `query_value_eq`
- `begin_value_query_capture`
- `queue_stdin_chunk`
- `symbolize_memory`
- `symbolize_register`

The backend may also expose additional capability flags for not-yet-implemented
features. Clients should gate behavior only on flags they understand.

Trace-related capability flags describe support, not whether tracing is
currently active for the session.

## Trace Artifacts

Trace output is backend-managed. Clients should not be required to provide a
trace file path up front.

When tracing is started, the backend may create a temporary NDJSON trace file
internally and return its path in the RPC result.

Current event types implemented by the backend:

- `backend_ready`
- `basic_block`

Future event types must be additive and gated by capabilities when applicable.

## Timeouts and Reconnection

A client timeout on a run-control request does not cancel guest execution.
Do not automatically replay `resume`, `single_step`, or `resume_until_*`:
execution is forward-only. A timed-out socket reader must be replaced before
it can safely read another response.

Dynamiq's user and system backends reconnect and make one best-effort
`query_status` call after a run-control timeout, while preserving the original
timeout for the caller. Successful resync updates live status and PC. If it
also times out, cached state remains running and the channel is reset again.
Output reads do not issue extra status requests. Raw RPC clients must perform
their own reconnect; `InstrumentationRpcClient.reconnect()` and the backend's
`reconnect_instrumentation_rpc()` helper are available for explicit recovery.

## Client Integration Notes

For `dynamiq`, the expected integration model is:

1. launch the SymFit backend process with `IA_RPC_SOCKET` set
2. wait for the Unix socket path to appear
3. call `capabilities`
4. call `query_status` and confirm the backend is in `paused` state
5. perform interactive inspection and run-control RPCs
6. tolerate normal socket closure when the target exits

Typical startup flow:

```text
spawn symfit target
wait for IA_RPC_SOCKET
capabilities
query_status
start_trace
get_registers
disassemble
single_step / resume_until_* / resume
stop_trace
```

Minimal example request sequence:

```jsonl
{"id":1,"method":"capabilities"}
{"id":2,"method":"query_status"}
{"id":3,"method":"start_trace","params":{"basic_block":true}}
{"id":4,"method":"get_registers","params":{"names":["rip","rsp","rax"]}}
{"id":5,"method":"disassemble","params":{"address":"0x401000","count":4}}
{"id":6,"method":"single_step","params":{"count":1}}
{"id":7,"method":"stop_trace"}
```

Client guidance:

- treat `capabilities` as the feature gate for optional UI/actions
- only issue register, memory-map, memory-read, and disassembly requests while paused
- expect address-like values in results to be hex strings
- if `pending_termination: true`, the backend is intentionally paused at a terminal
  condition and inspection requests remain valid
- use `resume` to let the queued terminal condition complete, or `close` to tear
  the session down immediately
- treat trace file paths returned by RPC as backend-created artifacts
- if the socket closes after a `resume` or `close` that finalized a terminal
  condition, treat that as a normal terminal shutdown

## Dynamiq Adapter Checklist

For an initial `dynamiq` integration, the adapter should:

- launch SymFit with `IA_RPC_SOCKET` set to a unique Unix socket path
- wait until the socket exists before opening a client connection
- issue `capabilities` first and cache the returned feature flags
- issue `query_status` next and verify the backend starts paused
- model backend state transitions using `query_status` plus RPC results
- allow inspection actions only while the backend is paused
- encode request addresses as hex strings such as `0x401000`
- decode register values, PCs, and addresses from hex strings in responses
- treat `unknown_method`, `unsupported_feature`, and `unsupported_arch` as feature-gating outcomes, not generic transport failures
- treat `invalid_state` as a client sequencing bug or stale UI action
- tolerate socket closure after `resume` when the target exits normally
- separately observe the backend process exit code when lifecycle ownership matters
- treat returned trace artifacts as optional telemetry outputs, not as the primary control plane

Recommended minimum command surface in `dynamiq`:

- session start
- session status
- registers
- memory read
- memory maps
- disassemble
- single step
- run until address
- run until any address
- run until basic block
- start trace
- stop trace
- resume
- pause

Recommended first-run validation:

- start a backend on `/bin/sleep 2`
- confirm `capabilities.protocol_version == 1`
- confirm initial `query_status.status == "paused"`
- start tracing and confirm `trace_active == true`
- fetch registers and disassembly at the current PC
- single-step once and confirm the PC changes or execution state remains coherent
- stop tracing and confirm the returned trace artifact path is stable
- resume and confirm either a later pause or clean exit

Reference client:

- `tests/symfit/interactive/ia_rpc_client.py` provides a minimal example client
  that can connect to an existing socket or spawn SymFit and issue one RPC call
  or a short sequence of RPC calls within the same session

## Error Codes

Current stable error code strings:

- `invalid_request`
- `invalid_params`
- `invalid_state`
- `not_attached`
- `invalid_address`
- `unknown_method`
- `unsupported_arch`
- `unsupported_feature`
- `internal_error`
- `solver_error`
- `solver_unknown`

## Migration Notes

1. Existing interactive clients continue to work with protocol v1.
2. New methods MUST be additive; avoid breaking v1 method semantics.

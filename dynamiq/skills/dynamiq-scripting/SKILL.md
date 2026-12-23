---
name: dynamiq-scripting
description: Use when implementing autonomous program analysis, testing, or security scanning workflows. For persistent session control with Python, including stepping, breakpoints, read and write watchpoints, memory inspection/search, symbolic stdin, path-constraint solving, and event tracing—without JSON-RPC round-trips.
---

# Dynamiq Scripting API Skill

Use this skill when building autonomous systems that need to control and analyze target programs programmatically. This is the Python scripting interface (not MCP).

For additional directions, please see <symfit main source directory>/dynamiq/skills/symfit-field-notes/SKILL.md

Examples below assume one of these setups:
- dynamiq is installed into the active Python environment, or
- you are running from the `dynamiq/` directory with `PYTHONPATH=src` (or from the monorepo root with `PYTHONPATH=dynamiq/src`)

Repo-local example runner:
```bash
cd /path/to/dynamiq
PYTHONPATH=src .venv/bin/python your_script.py
```

## When to Use Scripting API

The **Scripting API** (`ScriptSession` class) is designed for:
- **Autonomous testing**: Deterministic test suites with checkpoints and assertions
- **Security scanning**: Continuous analysis with breakpoints, memory watches, syscall tracing
- **CI/CD pipelines**: Automated validation of binary behavior before deployment
- **Complex workflows**: Multi-step analysis where session state must persist between operations

**Avoid scripting if:** You need interactive exploration with an LLM (use MCP instead).

## When to Use Symbolic Execution

Use symbolic execution when your question is about inputs causing something to happen, not about what is happening in a specific execution.

Appropriate uses:

- Constraint verification
- Reachability questions
- Arithmetic relationship recovery
- Differential path analysis

Inappropriate uses (concrete tools are better):

- Reading a register value at a known program counter value - just use get_registers
- Checking what's in a specific memory region - just use read_memory
- Confirming a function was called - a breakpoint is sufficient
- Any question with a concrete, already-known answer

Bear in mind that the concolic execution engine incorporated into Symfit is notably faster than classic symbolic execution tools such as Angr or Klee.
There is likely to be significantly less speed penalty for any symbolic branches taken. If the situation calls for multiple points to be tainted, do
not assume this will result in unmanageably slow execution speed. That being said, there's still a penalty associated with the Qemu tiny code generator.
If you're booting a particularly resource-intensive environement in system-mode (i.e, a large Android build as opposed to an Alpine livecd or something
 equally small), you may benefit from use of the snapshot feature to avoid having to wait for the image to boot.

Also worth noting is that the execution engine can still be vulnerable to taint explosions in system builds. When aggressive or broad tainting
strategies are required, it might benefit the performance and signal-to-noise level of the output to consider a PC filtering strategy.

As of the current version, breakpoints are not yet implemented in system builds. In lieu of this, run_until_address() can be used as a functional
equivalent.

## Usage Examples

For the appropriate use cases, an example of all four is attached:

# Constraint verification

Constraint verification answers: "what values can a symbolic variable take on the current execution path?" The primary tool is `query_value_range()`, but the label you pass it, and how you phrase the query window, determine whether the result is meaningful.

### Navigate to the site

In system mode, use `run_until_address`. In user mode, `bp_add` + `bp_run` also works. Always verify arrival — `run_until_address` returning does not mean it matched:

```python
result = session.run_until_address("0xdeadbeef", timeout=100)
stop = result.get("result", result)
reached = (stop.get("matched")
           or stop.get("matched_address") == "0xdeadbeef"
           or stop.get("pc") == "0xdeadbeef")
if not reached:
    print(f"[!] Did not reach target: {stop}")
    return None
```

### Obtain the right label

The label passed to `query_value_range` must be a **composite value label** — the label the CPU created when it loaded symbolic bytes as a wider integer. Do not use the per-byte labels returned by `symbolize_memory` (e.g. 0x24–0x27 for a 4-byte field); those leaf labels are unconstrained and the solver returns the full bit-width range.

The reliable source is a `recent_path_constraints()` entry's `left_label`:

```python
constraints = session.recent_path_constraints(limit=20)["result"]["constraints"]
entry = next(c for c in constraints if c["pc"] == "0xdeadbeef")
vlabel = f"0x{entry['left_label']:x}"
```

Each entry carries: `size` (bits), `left_label` / `right_label` (int), `op` (string, extended LLVM opcode), `op1` / `op2` (int operands), and `pc` (string, the address where the constraint was recorded). For Alloca operations, `op1`/`op2` are allocation bounds and `l1`/`l2` are the element-count and element-size labels.

**Caveat — `csel` checks are invisible to `recent_path_constraints`.** On AArch64, `cmp`+`csel` sequences produce ICmp labels inside the engine but never emit a `brcond`, so no path constraint is recorded. A census built solely on `recent_path_constraints` will report "NO COMPARE" for every `csel`-based check — which is exactly how validation is typically written. Corroborate negatives with a concrete parameter sweep or with `labels.dmp` (see field notes for the labels.dmp recipe).

### Phrase the bounded query correctly

`query_value_range` is **seed-anchored**: the bounded query must include the current concrete value of the label, or it fails with `"bounded query excludes the seed endpoint"` and returns a meaningless `min = max = 0`. This is a false negative, not a proof of unreachability.

Read the concrete value from the register before choosing bounds:

```python
regs = session.get_registers(["x0"])
seed = int(regs["result"]["x0"], 16)

r = session.query_value_range(label=vlabel, lo=0, hi=TARGET)["result"]
# r["max"] == TARGET  -> TARGET is reachable
# r["max"] <  TARGET  -> max IS the true upper bound
```

The bounded query returns richer results than a bare call: up to seven candidates (`seed`, `minimum`, `maximum`, `sample-1..4`), each with **per-byte assignments naming the contributing input bytes** (`symfit_input_24`, ...). That is byte-level provenance from a ~30 ms solver query.

### Interpret the result

The response includes: `seed` (int), `min` / `min_hex`, `max` / `max_hex`, `assumption_count` (int), and `soundness` (string — "unconditional" if `assumption_count == 0`, "conditional" otherwise). An unconditional result with `max >= TARGET` is the strongest confirmation.

A discrete exclusion (like `number != 45`) does not shrink the min/max range — the constraint is enforced but cannot be expressed as a contiguous interval. Use `query_value_eq(label, target)` to probe specific values within the range.

### Scope constraint collection on busy paths

Unscoped constraint collection on a kernel or framework path can drive the engine to OOM (~49 GiB observed). Scope collection to the function under study before symbolizing:

```python
session.set_constraint_pc_filter([{"start": hex(FN), "end": hex(FN + 0x2000)}])
# ... symbolize, navigate, query ...
session.clear_constraint_pc_filter()
```

### Produce auditable artefacts

`export_value_solver(label)` returns checkable SMT2 plus `constraint_count` and `recorded_branch_count`. This is the artefact worth putting in a report — it is independently verifiable.

# Reachability questions

Reachability answers: "does execution reach this address under these conditions?" The primary tools are **breakpoints** (not the symbolic solver). Symbolic execution answers "what *value* can this take", not "is this *reachable*".

### Basic pattern: breakpoint + control breakpoint

A breakpoint that does not fire proves nothing unless you verify the execution actually ran the expected path. Always set a **control breakpoint** at an address you know must execute (e.g. the function prologue, or a parse-path return that every valid input hits):

```python
TARGET = "0x1db1c"
CONTROL = "0x1d7d8"   # known-good: magic check, always executes

result = session.break_at_addresses([TARGET, CONTROL], timeout=120)
stop = result.get("result", result)

if stop.get("matched_address") == TARGET:
    print("Target reached")
elif stop.get("matched_address") == CONTROL:
    # Control fired; now continue to see if target fires afterwards
    session.step(1)  # step off the matched address
    result2 = session.run_until_address(TARGET, timeout=120)
    stop2 = result2.get("result", result2)
    if stop2.get("matched"):
        print("Target reached after control")
    else:
        print(f"Target NOT reached; terminal state: {stop2.get('termination_kind', 'unknown')}")
```

Report the terminal state (`termination_kind`) — "ran to completion without hitting the target" is a meaningful negative; "stopped early due to budget exhaustion" is not.

### System-mode breakpoints

System mode supports persistent breakpoints: `bp_add` arms them in the VM through the `set_breakpoints` RPC (up to 256), and the backend `capabilities` report `breakpoints` and `breakpoint_conditions`. Pass `privilege` (x86 CPL / AArch64 EL) and/or `root` (the `cr3` / `ttbr0_el1` value from `get_registers`) to restrict where a breakpoint fires, for example `session.bp_add(module="target", offset="0x5f0", privilege=0)`. Breakpoints fire on any resume, and continuing from a breakpoint PC does not re-trap.

Check the `armed` field returned by `bp_add`. If a backend does not support `set_breakpoints`, `bp_add` returns `armed: False` (and rolls back the client-side list if arming raises a different error). `bp_run` is a client-side loop over `break_at_addresses`, so it can still stop at an unarmed address. For one-shot stops, `run_until_address` and `break_at_addresses` work in both modes without arming persistent breakpoints.

### Step off before re-running

`run_until_address` returns immediately when the PC already sits on the target. A loop without an explicit step-off never progresses — the same address "fires" N times with identical registers, producing a wrong reachability conclusion:

```python
# After a breakpoint fires, step off before continuing
session.step(1)
result = session.run_until_address(NEXT_TARGET, timeout=120)
```

### Multi-site reachability

To test whether any of several addresses are reached:

```python
sites = ["0x1db1c", "0x1dad0", "0x1d840"]
control = "0x1d7d8"

result = session.break_at_addresses(sites + [control], timeout=120)
stop = result.get("result", result)
matched = stop.get("matched_address")

if matched in sites:
    print(f"Reached site {matched}")
    regs = session.get_registers(["x0", "x1", "x2"])
    # Inspect registers at the reached site
elif matched == control:
    print("Control reached; none of the target sites were hit first")
```

### When breakpoints are preferable to taint

Breakpoints need no taint, no shadow memory, no byte-copy mode, and no labels dump — they run at full engine speed. Prefer breakpoints when the question is about **values** or **reachability**. Use taint only when the question is about **provenance** (which input bytes reach a specific check on a parse path).

# Arithmetic relationship recovery

Arithmetic relationship recovery answers: "what formula relates the input bytes to this computed value?" The primary tools are `get_symbolic_expression` for the formula and `query_value_range` with bounds for per-byte provenance.

### Recover the formula

After reaching a site with a symbolic value in a register or memory location, symbolize it (if not already symbolic) and retrieve the expression:

```python
# Navigate to the site
result = session.run_until_address("0x1dabc", timeout=120)

# Read the symbolic label from the register
sym = session.read_symbolic_memory(addr, 4)
label = sym["result"]["bytes"][0]["label"]

# Get the engine's symbolic expression
expr = session.get_symbolic_expression(label=label)
print(expr["result"]["expression"])
# e.g.: "concat(input(63),input(62)) + (concat(input(55),input(54)) - 1) * concat(input(51),input(50))"
# which decodes to: total = finalFrameBlocks + (totalFrames - 1) * blocksPerFrame
```

The expression names individual input bytes (`input(N)` where N is the 0-indexed byte offset in the tainted region). `concat` assembles multi-byte fields in the endianness the CPU loaded them.

### Determine the feasible range

Combine with a bounded `query_value_range` to determine what values the formula can produce under the current path constraints:

```python
r = session.query_value_range(label=label, lo=0, hi=0xFFFFFFFF)["result"]
print(f"Range: [{r['min_hex']} .. {r['max_hex']}], assumptions: {r['assumption_count']}")
# e.g.: Range: [0x0 .. 0xffffffff], assumptions: 0
# meaning: the full 32-bit space is reachable with zero assumptions
```

An `assumption_count` of 0 and a max covering the full bit-width means the value is **unconstrained** — any 32-bit output is achievable by choosing the right inputs. This is the kind of finding that directly establishes an overflow is controllable.

### Per-byte provenance without a taint census

The bounded `query_value_range` result includes per-byte input assignments for each candidate (seed, minimum, maximum, samples). Each assignment names the input bytes that contribute — e.g. `symfit_input_50`, `symfit_input_51` for the `blocksPerFrame` field. This gives byte-level provenance in ~30 ms, compared to a full taint census that requires an entire run plus a labels dump.

### Export auditable SMT2

For a finding worth reporting, export the solver state:

```python
export = session.export_value_solver(label=label)
result = export["result"]
print(f"Constraints: {result['constraint_count']}, "
      f"Branches: {result['recorded_branch_count']}")
# The export_json field contains checkable SMT2
```

This produces an independently verifiable artefact: anyone can feed the SMT2 to Z3 and confirm the claimed range.

### Test specific witnesses

When the analysis claims a particular target value is reachable, verify with `query_value_eq`:

```python
r = session.query_value_eq(label=label, target=0x40000)["result"]
if r["relaxation_attempts"][0]["query_status"] == "sat":
    print("Value 0x40000 is reachable on the current path")
    # The result includes concrete byte assignments that produce this value
```

**Caution:** a witness that satisfies the constraints at this point may be an **invalid input** overall — downstream validation (including `csel` checks not in the constraint set) may reject it. Always solve-then-verify through the actual target.

# Differential path analysis

Differential path analysis answers: "what constraints differ between two execution paths?" This is useful for understanding why one input is accepted and another rejected, or for finding the minimal change needed to flip a branch.

### Compare constraints between two runs

Run the same binary with two different inputs (or the same input through two code paths) and compare the recorded constraints:

```python
# Run A: the accepted input
session_a.run_until_address(TARGET, timeout=120)
constraints_a = session_a.recent_path_constraints(limit=50)["result"]["constraints"]
pcs_a = {c["pc"] for c in constraints_a}

# Run B: the rejected input
session_b.run_until_address(TARGET, timeout=120)
constraints_b = session_b.recent_path_constraints(limit=50)["result"]["constraints"]
pcs_b = {c["pc"] for c in constraints_b}

only_a = pcs_a - pcs_b   # branches taken only by the accepted input
only_b = pcs_b - pcs_a   # branches taken only by the rejected input
common = pcs_a & pcs_b   # shared branch points
```

### Reset state between runs

Use `begin_value_solver_capture()` to clear the recorded branch and constraint history before the second run. Without this, the second run's constraints accumulate on top of the first:

```python
session.begin_value_solver_capture()
# Now re-execute or restore a snapshot and run again
```

Note: in user-mode, the constraint ring buffer holds only 256 entries — call `begin_value_solver_capture()` periodically on long paths to avoid silently losing older constraints.

### Generate alternative inputs with constraint negation

`solve_path_constraint(label, negate=True)` asks the solver: "give me an input that takes the opposite branch." The label must be a branch-condition label from `recent_path_constraints`, not a value label from `symbolize_register`:

```python
constraints = session.recent_path_constraints(limit=20)["result"]["constraints"]
# Find the branch you want to flip
branch = next(c for c in constraints if c["pc"] == "0x1d7d8")
branch_label = f"0x{branch['label']:x}" if isinstance(branch['label'], int) else branch['label']

alt = session.solve_path_constraint(label=branch_label, negate=True)
if alt["result"].get("status") == "sat":
    # The result contains concrete byte values that take the other path
    print("Alternative input found:", alt["result"])
else:
    print("Branch is infeasible to flip under current constraints")
```

### Differential analysis workflow

A typical differential analysis session:

1. **Identify the divergence point.** Run both inputs to the same target and compare which PCs appear in each constraint set.
2. **Inspect the diverging branch.** Use `get_path_constraint_smt2(label, False)` on a branch unique to one path to see the full constraint in SMT2 form. Use `get_path_constraint_evaluated(label, False)` for a more readable version with concrete values resolved.
3. **Attempt to flip it.** `solve_path_constraint(label, negate=True)` on the diverging branch yields the concrete bytes needed to take the other path.
4. **Verify the flip.** Feed the witness back through the target and confirm the other path is actually taken — witnesses satisfy the constraints the solver knows about, but downstream checks (especially `csel`-based checks invisible to the constraint set) may still reject the input.

## Quick Start

```python
from dynamiq.script_api import ScriptSession

# Simplest usage - QEMU auto-configured
with ScriptSession(target="/path/to/binary", args=["arg1"]) as session:
    session.step(5)                           # Step 5 instructions
    regs = session.get_registers(["rax"])    # Read registers
    session.bp_add("0x401000")                # Add breakpoint
    session.bp_run(timeout=2.0)               # Execute until breakpoint
    trace = session.trace_get(limit=100)      # Get execution trace
```

### System-mode VM quick start

Use `ScriptSession.system(...)` for instrumented `qemu-system` sessions:

```python
from dynamiq.script_api import ScriptSession

with ScriptSession.system(
    qemu_args=["-machine", "pc", "-display", "none", "-S"],
    arch="x86_64",
) as session:
    regs = session.get_registers(["rip", "rsp"])
    boot = session.read_memory("0x7c00", 4, address_space="physical")
```

System-mode sessions use QMP plus the instrumentation RPC socket. They can read
guest physical memory with `address_space="physical"` and do not expose stdin as
a target process stream. Snapshots (`take_snapshot`/`restore_snapshot`) are dispatched via QMP
`human-monitor-command` (`savevm`/`loadvm`) and require a writable qcow2 block
device (see the snapshot note under Symbolic Execution Support).

## Core Concepts

### 1. Session Lifecycle (context manager)
```python
# Automatic cleanup
with ScriptSession(target="/bin/ls", auto_start=True) as session:
    # Session started; ready for commands
    session.step(10)
    # Session auto-closes on exit
```

### 2. All AnalysisSession Methods Available
- **Lifecycle**: `start()`, `close()`, `capabilities()`
- **Execution**: `step()`, `run()`, `pause()`, `advance_basic_blocks()`, `run_until_address()`, `break_at_addresses()`
- **Breakpoints/watchpoints**: `bp_add()`, `bp_del()`, `bp_list()`, `bp_clear()`, `bp_run()`, `watch()`, `watch_clear()`
- **Inspection**: `get_registers()`, `read_memory()`, `read_symbolic_memory()`, `mem_search()`, `backtrace()`, `disassemble()`, `symbols()`, `list_memory_maps()`, `get_state()`
- **I/O**: `write_stdin()`, `write_stdin_and_advance()`, `read_stdout()`, `read_stderr()`
- **Tracing**: `trace_start()`, `trace_stop()`, `trace_status()`, `trace_get()`, `get_recent_events()`
- **Snapshots**: `take_snapshot()`, `restore_snapshot()`, `diff_snapshots()`
- **Annotations**: `annotate()`, `list_annotations()`
- **Constraints**: `get_path_constraint_evaluated()`, `get_path_constraint_smt2()`, `query_value_range()`, `query_value_eq()`, `begin_value_solver_capture()`, `begin_value_query_capture()`, `export_value_solver()`

Please note that `get_path_constraint_evaluated()` and `get_path_constraint_smt2()` will *only* work on labels that are associated with branch constraints. You may wish to check and see if the PC value associated with a label corresponds to a conditional branch before use, or use in conjunction with a breakpoint at a conditional branch. Additionally, label must be a branch-condition label that was actually recorded as taken during execution — not merely a label of branch-condition shape. Labels sourced from get_symbolic_expression or constructed independently aren't guaranteed to satisfy this; labels from `recent_path_constraints()` or a prior successful `solve_path_constraint()` call are. Passing a shape-valid but unrecorded label returns an error ("label has no recorded branch history") rather than a partial result.

Both functions require two arguments - a label as a hex string, and a boolean determining whether or not to flip the conditional branch in question when printing the constraints. The difference between the two is `get_path_constraint_evaluated()`, while retaining a format largely adhering to SMT2 output, will attempt to resolve concrete values associated with a label. This will produce output such as: (= (bvsgt (bvadd #xe0000efff2e90001 a!1) #x0000000000000010) true), which may prove to be more readable depending on your particular circumstance.

The purpose of `query_value_range()` and `query_value_eq()` is to iterate over the cumulative constraints associated with a particular label (i.e., what constraints to get to that execution path were already in place before the label was created?) to get a range of acceptable input values. `query_value_eq()` can also return a true/false value rather than a range to indicate whether or not a value one seeks to introduce is permissible with a given set of constraints.

All symbolic execution features — `query_value_range`, `query_value_eq`,
`get_path_constraint_smt2`, `get_path_constraint_evaluated`,
`begin_value_solver_capture`, `begin_value_query_capture`, and
`export_value_solver` — are available in both system-mode and user-mode
sessions.

**User-mode constraint limit:** User-mode sessions store path constraints in a
fixed 256-entry ring buffer. Once 256 constraints have been recorded, the oldest
entries are overwritten. System-mode sessions use a dynamically growing array
with no hard cap. If your user-mode analysis involves long execution paths with
many branches, call `begin_value_solver_capture()` periodically to reset the
recorded state and avoid silently losing older constraints.

#### Choosing the right label

The label passed to `query_value_range` or `query_value_eq` must be a **composite value label** — the label the CPU created when it loaded multiple symbolic bytes as a wider integer for comparison. Do **not** use the per-byte labels returned by `symbolize_memory` (e.g. 0x24–0x27 for a 4-byte symbolization). Those leaf labels have no connection to the branch-condition dependency graph, and the solver will return an unconstrained range (asserted=0).

The reliable way to obtain the composite value label is from the `left_label` field of a path constraint entry:

```python
constraints = sess.recent_path_constraints(limit=8)["result"]["constraints"]
# Pick a constraint whose left operand IS the value (not a derived subtraction).
# For example, `number <= 60` has left_label = the loaded 32-bit number.
entry = next(c for c in constraints if c["pc"] == "0x4011cb")
vlabel = f"0x{entry['left_label']:x}"
```

Avoid using `left_label` from equality/inequality constraints where the compiler
has transformed the comparison into a subtraction (e.g. `number - 45 != 0`),
because the resulting label represents the subtraction expression, not the
original value.

#### Interpreting `query_value_range` results

The solver returns `min` and `max` bounding the feasible range under the
current path constraints. A discrete exclusion (like `number != 45`) does not
change the reported min/max — the constraint is enforced but cannot be expressed
as a contiguous range. Use `query_value_eq` to probe specific values within the
range.

Pass `hi=0` to let the solver use the label's full bit-width maximum rather than
supplying an explicit upper bound.

#### Interpreting `query_value_eq` with `relaxation: "auto"`

With `relaxation: "auto"`, the solver tries progressively weaker constraint
profiles until one returns `sat`:

1. **`full-path-and-loads`** — all recorded path constraints plus load
   dependencies. A `sat` here means the value is reachable on the current
   execution path.
2. **`path-without-branch-loads`** — path constraints without branch-load
   assumptions.
3. **`target-and-target-loads`** — only the target expression's own load
   dependencies, ignoring all path constraints.

The `selected_profile` field in the result tells you which level produced
the `sat`. If only the most relaxed profile returns `sat`, the value is
**not feasible on the current path** — it is only representable by the
underlying bitvector. Check `relaxation_attempts[0].query_status` for the
path-constrained answer:

```python
result = sess.query_value_eq(label=vlabel, target=69)["result"]
# Was it satisfiable under the full path constraints?
strict = result["relaxation_attempts"][0]
if strict["query_status"] == "sat":
    print("Value is reachable on the current path")
else:
    print(f"Value is infeasible on this path (relaxed to {result['selected_profile']})")
```

#### `read_symbolic_memory(address, size)`

Returns the symbolic label state for a memory region without modifying it.
The response contains a `bytes` array where each entry has `offset`,
`symbolic` (bool), and `label` (hex string). This is useful for inspecting
whether memory has been tainted and which labels are associated with it,
without the side effects of `symbolize_memory`.

#### Capture and export functions

`begin_value_solver_capture()` and `begin_value_query_capture()` reset the
solver's internal branch/constraint caches and recorded branch history. Call
one of these before re-executing past new branches to build a fresh
constraint set for subsequent value queries. Both return `{"status": "started"}`.

`begin_value_query_capture()` calls `begin_value_solver_capture()` internally
— the two are equivalent in the current implementation.

`export_value_solver(label)` exports the Z3 solver state for a value label
as a JSON object containing the SMT2 representation, target metadata (symbol
name, bit-width, input offsets), and the path constraints that were active.
The result includes `export_json` (string) and `export_json_len` (int).

Because the capture functions clear all recorded state, call
`export_value_solver` **before** `begin_value_solver_capture` if you want
the export to include the current path constraints:

```python
# Export with constraints, then reset for a new capture
export = sess.export_value_solver(label=vlabel)
print(export["result"]["export_json_len"])

# Now clear state for the next execution segment
sess.begin_value_solver_capture()
```

### 3. Symbolic Execution Support

The scripting API now exposes symbolic-execution helpers through `AnalysisSession`:
- `symbolize_memory(address, size, name=None)`
- `symbolize_register(register, name=None)`
- `get_symbolic_expression(label)`
- `recent_path_constraints(limit=16)`
- `path_constraint_closure(label)` — nested constraint closure for a branch-condition label; the returned constraint list excludes the root label itself
- `solve_path_constraint(label, negate=True)`
- `dynamiq.script_helpers.solve_for(session, target_pc, replay, ...)` for verified rerun through a harness-specific replay adapter

Important:
- Dynamiq does not symbolize argv, stack buffers, heap buffers, or derived parser buffers automatically.
- For stdin-driven input, prefer `write_stdin(..., symbolic=True)`. When the runtime supports `queue_stdin_chunk`, dynamiq records each stdin write as an ordered concrete or symbolic chunk, and the consumed stdin bytes become symbolic automatically at the syscall boundary. `queue_stdin_chunk` itself only records chunk metadata (`size`, `symbolic`) and reserves a `stream_offset` for symbolic chunks — it does not push bytes into the target's stdin pipe; `write_stdin` handles both the queuing and the actual write. You generally won't call `queue_stdin_chunk` directly, but its bookkeeping is what `get_state()["pending_stdin_bytes"]` / `pending_symbolic_stdin_bytes` reflect.
- Use explicit `symbolize_memory(...)` or `symbolize_register(...)` for non-stdin sources or when you want to symbolize a later derived buffer instead of the original stdin stream.
- Snapshot API calls are dispatched via QMP `human-monitor-command` (HMP
  `savevm`/`loadvm`), which runs in QEMU's main loop context. A QMP control
  channel is required (system-mode sessions create one automatically).
  In system-mode sessions, `take_snapshot()` and `restore_snapshot()` require a
  writable block device for QEMU's `save_snapshot`/`load_snapshot` to store VM
  state. For kernel-only VMs (no disk), add a scratch qcow2 drive:
  ```python
  # Create a scratch qcow2 for snapshot storage
  import subprocess, tempfile, os
  fd, snap_path = tempfile.mkstemp(suffix=".qcow2")
  os.close(fd)
  subprocess.check_call(["qemu-img", "create", "-f", "qcow2", snap_path, "64M"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

  with ScriptSession.system(
      qemu_args=[
          "-machine", "pc", "-m", "2048M",
          "-kernel", "/path/to/bzImage", "-initrd", "/path/to/initramfs.cpio.gz",
          "-drive", f"file={snap_path},format=qcow2,if=none,id=snap0",
          # ... other args ...
      ],
      arch="x86_64",
  ) as session:
      session.take_snapshot(name="pre_exploit")
      # ... do work ...
      session.restore_snapshot("pre_exploit")
  ```
  The drive uses `if=none` so it is not visible to the guest as a boot disk.

Typical symbolic stdin workflow:
```python
with ScriptSession(target="/path/to/target", auto_start=True) as session:
    session.write_stdin("1\n", symbolic=False)   # concrete menu choice
    session.write_stdin("AAAA", symbolic=True)   # symbolic stdin payload
    session.advance(mode="continue", timeout=2.0)

    # Once the target has consumed the stdin bytes, inspect memory or registers.
    mem = session.read_memory("0x404030", 8)
    first_symbolic = next(
        entry["label"]
        for entry in mem["result"]["symbolic_bytes"]
        if entry["symbolic"]
    )

    expr = session.get_symbolic_expression(first_symbolic)
    recent = session.recent_path_constraints(limit=8)
    label = recent["result"]["constraints"][0]["label"]
    closure = session.path_constraint_closure(label)
    model = session.solve_path_constraint(label, negate=True)
    assert closure["result"]["root"]["label"] == label
```

Use `solve_for` when you need to prove a target PC is reachable. It negates
recent path constraints and asks a replay adapter to rerun the real harness with
the candidate bytes. The adapter is responsible for patching seed input,
launching the target, driving WAIT states, closing stdin, setting verification
breakpoints, and returning `{"reached": True}` only after the target PC is
actually hit.

For deeper exploration, the adapter's replay verdict may return additional
`candidates`. `solve_for` queues those candidates breadth-first and keeps
replaying them up to `max_replays`, which is useful when SymFit reruns are cheap.

Symfit constraints are presented in the form of SMT logic formulas. When presented
with a situation where grep or any other means are necessary to identify constraint
outputs, it's worth having examples of what the output will look like. The output of
get_expr can be expected to look like this:

(0xff <= concat(((((0x80 + concat(input(3), input(2)))) >> 8) & 0xffffff), (-128 + input(0))))

Similarly, other fields within the path constraint object, such as the associated program
counter value, the instruction (conveyed as extended LLVM; includes instructions such as
Mul and ICmp), and other details such as whether or not the conditional branch being
evaluated has been taken may be present. Cumulatively, the output can be expected to look
like this:

PC 0x42153529b8  ICmp  taken=True
  (((int32_t) 0) <= ((int32_t) concat(((((0x80 + concat(input(3), input(2)))) >> 8) & 0xffffff), ((((-128 + input(0))) >> 7) & 0x1))))

Being derived from this code:

```python
try:
    constraints = sess.recent_path_constraints(
        limit=8)["result"].get("constraints", [])
    p(f"  {len(constraints)} constraints recorded during this execution path:\n")
    for c in constraints:
        lbl   = c.get("label", "?")
        taken = c.get("taken")
        expr_c = get_expr(sess, lbl)
        if "unavailable" in expr_c:
            continue
        p(f"  PC 0x{int(c['pc'],16):x}  {c['op']}"
          f"  taken={taken}")
        p(f"    {expr_c}")
except Exception as e:
    p(f"  (constraints unavailable: {e})")
```


```python
from dynamiq.script_helpers import BytesReplayAdapter, solve_for

def run_candidate(candidate: bytes, target_pc: str, timeout: float) -> dict:
    # Harness-specific replay and verification.
    return {"reached": False}

replay = BytesReplayAdapter(seed=seed_bytes, runner=run_candidate)
result = solve_for(session, "0x4218b6faf0", replay, limit=16, max_replays=128)
```

### 4. Auto-Detection (Zero Configuration)
```python
# QEMU binary path auto-detected from target architecture
# RPC socket auto-created in temp directory
# Everything just works
with ScriptSession(target="/bin/ls") as session:
    pass
```

### 5. Blocked Syscalls Are Inspectable

When `advance(mode="continue")` returns `session_status == "blocked"` and
`stop_reason == "syscall_block"`, the guest is sleeping in a host syscall such
as `read`, `poll`, `recv`, `futex`, or `wait`. Treat that like an inspectable
stop:

```python
with ScriptSession(target="/bin/myapp", auto_start=True) as session:
    stopped = session.advance(mode="continue", timeout=5.0)
    if stopped["state"]["session_status"] == "blocked":
        regs = session.get_registers(["rip", "rsp"])
        maps = session.list_memory_maps()
        buf = session.symbols(name_filter="input_buf")["result"]["symbols"][0]["loaded_address"]
        before = session.read_memory(buf, 16)
        session.symbolize_memory(buf, 16, name="blocked_input")
```

This is the right time to inspect or symbolize known buffers before sending
more stdin or calling `close_stdin()`. Do not set blind breakpoints just to make
the target inspectable.

When stdin may immediately unblock execution and hit a breakpoint, prefer
`write_stdin_and_advance(...)` over separate `write_stdin()` and
`advance(mode="continue")` calls:

```python
with ScriptSession(target="/bin/myapp", auto_start=True) as session:
    session.bp_add("0x401234")
    session.advance(mode="continue", timeout=5.0)  # stops blocked in read()
    hit = session.write_stdin_and_advance(b"A", timeout=5.0)
    assert hit["result"]["advance"]["stop_reason"] == "breakpoint"
```

This writes stdin and then observes the next stop without issuing an extra
resume first, avoiding a race where the process can hit the breakpoint and exit
between two separate calls.

## Helper Utilities

Import from `dynamiq.script_helpers`:

### Convenience Functions
```python
from dynamiq.script_helpers import (
    run_until_event,
    run_until_instruction,
    collect_trace_between_addresses,
    inspect_function_with_trace,
)

# Run until syscall event
event = run_until_event(session, ["syscall"], timeout=2.0)

# Run until instruction mnemonic
if run_until_instruction(session, "call"):
    print("Found call instruction")

# Trace execution between two addresses
trace = collect_trace_between_addresses(session, "0x401000", "0x401100")
```

### Context Managers
```python
from dynamiq.script_helpers import (
    breakpoint_group,
    trace_region_context,
    MemoryWatch,
)

# Temporary breakpoint group
with breakpoint_group(session, ["0x401000", "0x401100"]):
    session.bp_run(timeout=10.0)

# Trace specific region
with trace_region_context(session, "0x401000", "0x402000"):
    session.run(timeout=5.0)

# Watch memory for changes
watch = MemoryWatch(session, "0x404000", 32)
watch.check()  # Returns True if memory changed
```

### Assertions for Testing
```python
from dynamiq.script_helpers import (
    assert_memory_pattern,
    assert_register_value,
    checkpoint_restore_test,
)

# Validate memory
assert_memory_pattern(session, "0x401000", b"\x55\x48\x89", "function prologue")

# Validate registers
assert_register_value(session, "rax", "0x42", "return value")

# Repeatable testing via checkpoint/restore
def test_scenario(s):
    s.step(10)
    return s.get_registers(["rax"])

results = checkpoint_restore_test(session, test_scenario, num_iterations=3)
```

## Common Workflows

### Workflow 1: Breakpoint-Driven Analysis
```python
with ScriptSession(target="/bin/ls", auto_start=True) as session:
    # Find main in the main executable.
    symbols = session.symbols(name_filter="main")
    main_addr = symbols["result"]["symbols"][0]["loaded_address"]
    
    # Run to main
    session.bp_add(main_addr)
    session.bp_run(timeout=2.0)
    
    # Inspect at main
    regs = session.get_registers(["rsp", "rip"])
    print(f"At main: RIP={regs['result']['registers']['rip']}")
```

For shared libraries, prefer module-relative breakpoints so ASLR and `dlopen`
do not force you to recompute absolute addresses:

```python
with ScriptSession(target="/bin/myapp", auto_start=True) as session:
    session.bp_add(module="libc.so", symbol="malloc")
    session.bp_add(module="libffmpeg.so", offset="0xad1548")
    session.bp_run(timeout=5.0)
```

Dynamiq can query memory maps while the target is running, so module-relative
breakpoint resolution does not require manually pausing just to read `maps`. If
the module has not been loaded yet, run until after the `dlopen` point and retry
the same module-relative `bp_add`.

### Workflow 2: Trace Syscalls
```python
with ScriptSession(target="/bin/ls", auto_start=True) as session:
    session.trace_start(event_types=["syscall"])
    
    for _ in range(100):
        session.step(count=10, timeout=1.0)
    
    trace = session.trace_get(limit=1000)
    for event in trace["result"]["trace"]:
        print(f"Syscall: {event.get('name')}")
```

### Workflow 3: Memory Search
```python
with ScriptSession(target="/bin/myapp", auto_start=True) as session:
    # Find a JP2 box signature without guessing the heap address.
    result = session.mem_search(
        b"\x00\x00\x00\x0cjP  ",
        start="0x4000000000",
        end="0x4200000000",
    )
    print(result["result"]["matches"])
```

Omit `start` and `end` to search all readable mapped regions. Use bytes for
binary signatures; strings are treated as byte-sized latin-1 text.

### Workflow 4: Automated Testing
```python
def test_function():
    with ScriptSession(target="/bin/myapp", auto_start=True) as session:
        # Set breakpoint at function
        session.bp_add("0x401234")
        session.bp_run(timeout=2.0)
        
        # Verify state at breakpoint
        state = session.get_state()
        assert state["state"]["session_status"] == "paused"
        
        # Read memory, inspect registers
        memory = session.read_memory("0x404000", 32)
        assert memory["result"]["bytes"] == "deadbeef..."
        
        # Verify function was called
        return True
```

### Workflow 5: Memory Watching
Use runtime read/write watchpoints when you need to stop at the exact instruction
that writes a watched guest address range:

```python
with ScriptSession(target="/bin/myapp", auto_start=True) as session:
    session.watch(address="0x41651d47a0", size=8, mode="write")
    # mode="read" is also acceptable in a watch() call

    hit = session.advance(mode="continue", timeout=5.0)
    assert hit["result"]["stop_reason"] == "watchpoint"
    print(hit["state"]["watchpoint"])

    # The store has not executed yet at the watchpoint stop. Continuing
    # reexecutes that instruction once, then later matching writes still trap.
    session.advance(mode="continue", timeout=5.0)
```

Watchpoints are persistent until `watch_clear()` or session close. They work in
both concrete and symbolic execution modes. Use them for corruption debugging,
for example catching the write that changes a struct field or heap metadata.

Use polling-style `MemoryWatch` only when you want change detection from Python
and do not need the exact writer instruction:

```python
from dynamiq.script_helpers import MemoryWatch

def on_change(addr, old, new):
    print(f"Memory changed at {addr}: {old.hex()} → {new.hex()}")

with ScriptSession(target="/bin/ls", auto_start=True) as session:
    watch = MemoryWatch(session, "0x404000", 8, on_change=on_change)
    
    with watch:
        while not watch.check():
            session.step(count=1, timeout=1.0)
            # Check triggers on_change callback if memory changed
```

### Workflow 6: Mixed Concrete and Symbolic Stdin
```python
with ScriptSession(target="/bin/myapp", auto_start=True) as session:
    session.write_stdin("1\n", symbolic=False)    # concrete menu input
    session.write_stdin("AAAA", symbolic=True)    # symbolic stdin payload
    session.advance(mode="continue", timeout=2.0)

    # Inspect where the program consumed the stdin bytes.
    mem = session.read_memory("0x404030", 8)
    symbolic_labels = [
        entry["label"]
        for entry in mem["result"]["symbolic_bytes"]
        if entry["symbolic"]
    ]

    if symbolic_labels:
        expr = session.get_symbolic_expression(symbolic_labels[0])
        print(expr["result"]["expression"])
```

## Required Operating Rules

1. **Always use context manager for cleanup**
   ```python
   with ScriptSession(target=...) as session:
       # Session will be properly closed even if exception occurs
   ```

2. **Check session status before operations**
   ```python
   if session.is_paused:
       regs = session.get_registers()
   ```

3. **Use helper functions for complex patterns**
   - Don't manually loop checking PC; use `run_until_event()`, `run_until_instruction()`
   - Don't manually manage breakpoint sets; use `breakpoint_group()`
   - Don't manually track checkpoints; use `checkpoint_restore_test()`

4. **Understand instruction vs. basic block stepping**
   ```python
   session.step(count=5)                    # Step 5 instructions
   session.advance_basic_blocks(count=3)    # Advance 3 basic blocks
   ```

5. **Use assertions for test validation**
   ```python
   assert_register_value(session, "rax", "0x42")  # Fails loudly if mismatch
   assert_memory_pattern(session, "0x401000", b"...")
   ```

6. **Override only what you need**
   ```python
   # Default QEMU auto-detection works; override only if needed
   with ScriptSession(
       target="/bin/ls",
       qemu_config={"qemu_user_path": "/custom/qemu-x86_64"}  # Override only QEMU path
   ) as session:
       pass
   ```

7. **Use queued symbolic stdin for stdin-driven input**
   ```python
   session.write_stdin("menu\n", symbolic=False)
   session.write_stdin("AAAA", symbolic=True)
   ```
   This is the preferred path for stdin. Use `symbolize_memory(...)` only for non-stdin sources or later derived buffers.

8. **Verify symbolic state immediately**
   ```python
   mem = session.read_memory(buf, 8)
   assert mem["result"]["symbolic_bytes"][0]["symbolic"] is True
   label = mem["result"]["symbolic_bytes"][0]["label"]
   expr = session.get_symbolic_expression(label)
   ```

## Error Handling

Errors are Python exceptions (not JSON), making debugging easier:

```python
from dynamiq.errors import InvalidStateError

try:
    session.read_memory("0x401000", 1000000)  # Size too large
except InvalidStateError as e:
    print(f"Error: {e}")
    # Handle gracefully in autonomous context
```

Per-call size limits come from the backend RPC and differ by mode:

| Call | User mode | System mode |
|---|---|---|
| `read_memory` | 0–4096 bytes | 0–256 bytes |
| `write_memory` | 1–4096 bytes | 1–256 bytes |
| `symbolize_memory` | 1–4096 bytes | up to 65536 bytes (`max_symbolize_bytes`) |

Chunk larger reads and writes across multiple calls rather than requesting one
large transfer.

Currently, there is a maximum of 1024 read and 1024 write watchpoints that may
be set at any given time. At this time, watchpoints cannot be cleared on an
individual basis. A call to clear watchpoints will result in all being lost.

Beware that Dynamiq will need RPC calls to be functioning correctly to
communicate with the Symfit backend. If sandboxing is being employed, this may
prevent API calls from functioning properly. It may help to review any
environmental constraints should this issue arise.

## Integration with Autonomous Systems

The Scripting API is designed for **non-interactive automation**:

- **No human intervention needed**: QEMU auto-detected, sockets auto-created
- **Deterministic execution**: 'Checkpoint/restore for repeatable test scenarios
- **Full state access**: Get complete ExecutionState dict, not just formatted JSON
- **Long-running safe**: Context managers and assertions prevent resource leaks

Example autonomous security scanner:

```python
def scan_binary(binary_path):
    issues = []
    
    with ScriptSession(target=binary_path, auto_start=True) as session:
        # Find all syscalls
        session.trace_start(event_types=["syscall"])
        for _ in range(1000):
            session.step(count=10, timeout=1.0)
        
        trace = session.trace_get(limit=10000)
        
        # Detect dangerous syscalls
        dangerous = ["execve", "system", "setuid"]
        for event in trace["result"]["trace"]:
            if event.get("name") in dangerous:
                issues.append(f"Dangerous syscall: {event['name']}")
        
        # Check for stack buffer overflows
        # ... more analysis ...
    
    return issues
```

## Comparison: MCP vs Scripting API

| Operation | MCP | Scripting |
|-----------|-----|----------|
| One line of Python to step 5x | ❌ Multiple JSON-RPC calls | ✅ `session.step(5)` |
| Maintain session state | ❌ Manual in LLM | ✅ Automatic |
| Set 3 breakpoints | ❌ 3 separate tool calls | ✅ `session.bp_add()` × 3 (auto-batched) |
| Checkpoint/restore | ❌ Manual snapshots | ✅ `checkpoint_restore_test()` |
| Error handling | ❌ JSON errors | ✅ Python exceptions |
| Real-time feedback | ✅ Interactive with human | ❌ Not interactive |
| Setup overhead | ✅ None (MCP server) | ❌ Python environment needed |

## Examples

See `examples/` directory:
- `script_basic_control.py` — Basic session start/step/inspect operations
- `script_automated_testing.py` — Test harness with assertions and checkpoint/restore
- `script_security_analysis.py` — Syscall tracing, memory analysis, function detection

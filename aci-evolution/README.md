# ACI Evolution pilot scaffold

This subproject implements the first benchmark and runner milestones from the implementation handoff. It
keeps benchmark construction and grading in a trusted source-side directory,
and emits a separate public task directory containing only a stripped ELF and
its public manifest.

The pilot includes a local smoke fixture and 26 pinned Test-Comp tasks from
seven families: `c/bitvector/byte_add`, `c/bitvector`, `c/bitvector-loops`,
`c/loop-invariants`, `c/loops`, `c/array-patterns`, and `c/recursive`. The seed task’s official
input is `c/bitvector/byte_add-1.i` at commit
`7efe28dd29576b46927b7a34e8f742bd90966a75` (`testcomp26`); source path and hash
are recorded in `benchmark/catalog.json`. The upstream tag identifies the final
Test-Comp 2026 task set ([official benchmark page](https://test-comp.sosy-lab.org/2026/benchmarks.php)).
Each vendored task includes its published YAML specification and verified
source hash. The builder checks that the catalog’s input filename and expected
`unreach-call` verdict match the pinned spec. It adapts supported 8-bit,
16-bit and 32-bit nondeterministic scalar calls to fixed-width little-endian
stdin. Public manifests describe the ordered scalar widths and encodings using
anonymous field indices; source variable and function names remain private. The upstream
source is not modified; an assertion diagnostic filename is replaced by an
opaque name in the private build copy where needed. The builder observes the
externally visible `reach_error` function entry in an `-O0` build, then strips
that exact ELF. The build uses a non-PIE x86-64 ELF so target addresses are
stable. The grader replays submitted bytes under GDB and checks whether the
target instruction address was hit; program output is not the score.
Builds are pinned to GCC 13.3.0 and Binutils 2.42 with fixed GNU11 flags;
the builder rejects other toolchain versions.
The private build record captures the exact compiler, linker and strip versions,
compiler flags, target ABI, adapted-source hash, and nondeterministic input/EOF
contract alongside the reference ELF and witness.

> [!NOTE]
> This README covers the original pilot scaffold and the harness mechanics. For
> the full chronological record of results (Hard Suites v2-v5, the system-mode
> kernel benchmark, live agent A/B evaluations, and what was promoted into
> Dynamiq), see [DESIGN_AND_PROGRESS.md](DESIGN_AND_PROGRESS.md).

## Benchmarks, harnesses, and commands at a glance

Benchmark catalogs under `benchmark/`:

| Catalog | Tasks | Notes |
|---|---|---|
| `catalog.json` | 26 | Original pilot: seven Test-Comp families, `-O0`, schema'd stdin (built by `demo-testcomp` / `dynamiq-smoke`). |
| `hard_catalog.json` | 12 | Stripped `-O2` Test-Comp hard suite (`build-hard --catalog hard`). |
| `realworld_hard_catalog.json` | 12 | Hard Suite v2: Coreutils, AWS C Common, RERS (`--catalog realworld`). |
| `realworld_hard_v3_catalog.json` | 6 | Hybrid Hard Suite v3 (`--catalog realworld-v3`). |
| `realworld_hard_v4_catalog.json` | 6 | Hard Suite v4 with crc32 / zlib / base64 envelopes (`--catalog realworld-v4`). |
| `kernel/kernel_catalog.json` | reuses the catalogs above | System-mode kernel-module counterpart (60 of 62 tasks build); see [benchmark/kernel/README.md](benchmark/kernel/README.md). |

Agent harnesses: `codex` (`runner/codex.py`) and `agy` (Antigravity CLI,
`runner/agy.py`). Batch and evolution configs select one with
`"harness": "codex" | "agy"` (see `configs/*.example.json`; most recorded
results used `agy`). The system-mode kernel A/B harness
(`benchmark/kernel/eval_ab.py`) also supports `--runner opencode|codex|claude`.

`python3 -m aci_evolution` subcommands (run with `PYTHONPATH=aci-evolution`):

| Group | Subcommands |
|---|---|
| Build and grade | `build`, `build-hard`, `demo`, `demo-testcomp`, `grade` |
| Live smoke | `dynamiq-smoke` |
| Agent runs | `prepare-task`, `codex-baseline`, `codex-batch` (honors `"harness"`) |
| Optimizer | `summarize-trajectories`, `prepare-optimizer`, `propose-candidate`, `validate-candidate`, `decide-candidate` |
| Evolution | `evolve`, `freeze-interface`, `final-eval` |

Interface bundles under `interface/`: `baseline` (no extension tools),
`dynamiq-v3` (thin wrappers over the promoted Dynamiq workflows), and the
archived `evolved-gen4` / `evolved-gen5` bundles.

Run the complete local path from the repository root:

```sh
PYTHONPATH=aci-evolution python3 -m aci_evolution demo --work-dir /tmp/aci-evolution-demo
PYTHONPATH=aci-evolution python3 -m aci_evolution demo-testcomp --work-dir /tmp/aci-testcomp-demo
```

Run offline unit and end-to-end checks:

```sh
PYTHONPATH=aci-evolution python3 -m unittest discover -s aci-evolution/tests -v
```

Exercise symbolic stdin and candidate replay through Dynamiq's existing
`ScriptSession` API (requires an instrumented QEMU build):

```sh
PYTHONPATH=aci-evolution:dynamiq/src python3 -m aci_evolution dynamiq-smoke \
  --work-dir /tmp/aci-evolution-dynamiq \
  --qemu-user build/symfit/x86_64-linux-user/symfit-x86_64
```

This sends four symbolic bytes, confirms the all-zero seed reaches the miss
branch, asks Dynamiq's existing `solve_for` helper for the hit branch, then
replays its candidate in a fresh session. The independent GDB grader remains
the score authority.

Run the same workflow on the pinned Test-Comp task by adding `--testcomp`:

```sh
PYTHONPATH=aci-evolution:dynamiq/src python3 -m aci_evolution dynamiq-smoke \
  --testcomp --work-dir /tmp/aci-testcomp-dynamiq \
  --qemu-user build/symfit/x86_64-linux-user/symfit-x86_64
```

The command stores the full solver trajectory and independent replay score
under `WORKDIR/records/`, and succeeds only when Dynamiq replay and the GDB
grader both pass.

The 8-bit loop-invariant task can also be exercised through the same API:

```sh
PYTHONPATH=aci-evolution:dynamiq/src python3 -m aci_evolution dynamiq-smoke \
  --testcomp-task-id case_0047 --work-dir /tmp/aci-loop-invariant-smoke \
  --qemu-user build/symfit/x86_64-linux-user/symfit-x86_64
```

## Opt-in Codex / Antigravity baseline

The examples below use the Codex harness; batch and evolution configs can select
the Antigravity CLI harness instead with `"harness": "agy"`.

The baseline runner prepares a fresh public task workspace for a Codex
CLI session with one Dynamiq MCP server, enables the existing `ScriptSession`
Python API, records Codex JSONL events and redacted Dynamiq API logs, and leaves
scoring to the independent GDB grader. The MCP process runs in a
network-isolated bubblewrap namespace with only the public task, selected
interface bundle, instrumented QEMU, and Dynamiq source mounted into it.
Codex's `workspace-write` network access is explicitly disabled in its CLI
configuration; the MCP and candidate-validation workers also use network-off
bubblewrap namespaces.
The Codex CLI uses its own login state; arbitrary environment variables are
not forwarded to it. This command invokes a real model and may consume API
credits. Each run hashes the canonical MCP tool schemas and records that
interface hash for later paired-run comparison.

Run records report `dynamiq_used` from observed API logs, plus separate MCP
and script API call counts; trajectory briefings include both call paths. A
missing log is reported as unknown rather than as static-only. This is
observational evidence, not proof that a tool call contributed to the answer.
The realistic baseline keeps shell and disassembly access consistent between
interface versions. If agents solve tasks without Dynamiq, report those runs
separately and use a predeclared Dynamiq-centric condition for claims about
interface effects.

Both Codex harnesses require a configured `outer_sandbox`. Supply an
`outer_sandbox` object in batch/evolution JSON configuration, or pass a JSON
object with that key's contents to `codex-baseline` and `propose-candidate` via
`--outer-sandbox-config`. Two modes are supported:

1. Built-in `bubblewrap` outer isolation (recommended on Linux hosts with user
   namespaces and a systemd user manager):

```json
{"kind":"bubblewrap","controller_home":"/path/to/dedicated-0700-codex-home"}
```

This mode requires `--codex` (or config `codex`) to point to the absolute native
Codex ELF binary. It wraps Codex in a `systemd-run --user --scope` cgroup
(`MemoryMax=8G`, `MemorySwapMax=0`, `TasksMax=128`, `RuntimeMaxSec=<time_limit>`)
and an outer `bwrap` namespace mounting only system binaries/libraries, the
native Codex ELF, read-only controller files, the dedicated `0700` controller
home (mapped to `/home/aci-controller`), the task/optimizer workspace (with
protected files mounted read-only), and the current run directory. Inside Codex,
a named `aci` permissions profile denies `:root` and allows shell tools to write
only to the workspace (excluding protected files) and `/tmp/aci-tool-tmp`,
blocking access to `/home/aci-controller` credentials, `run_dir` logs, private
benchmark files, and host networking. The Dynamiq MCP server runs in a nested
network-off `bwrap --unshare-net` worker with `default_tools_approval_mode = "approve"`
so unattended runs can invoke Dynamiq MCP tools while local shell commands stay
network-isolated (note: Codex's Linux network-off seccomp blocks `bind(AF_UNIX)`,
so under `bubblewrap` isolation dynamic analysis runs through the Dynamiq MCP
server rather than direct `ScriptSession` subprocesses).

2. A hash-pinned external argv wrapper:

```json
{"executable":"/trusted/bin/aci-agent-sandbox","sha256":"<64-hex-sha256>","args":[]}
```

The executable is prepended to the Codex argv without a shell. The wrapper must
restrict the tested agent's file view to its prepared public workspace and
required runtime files, keep private benchmark sources and witnesses
inaccessible, and block network access from the agent's shell/tool environment
while allowing the Codex model transport. Its configured SHA-256 is checked
when loading the configuration and immediately before each run. Both harnesses
disable workspace networking, hosted web search, app connectors, browser tools,
multi-agent delegation, and goals. Pinning verifies wrapper identity; operators
must validate its isolation behavior on the target host. The MCP worker remains
separately isolated.

Host-permission probes on 2026-12-17 verified both the command sandbox and the
complete `BubblewrapSandbox` stack (`CodexHarness` + nested MCP worker running
symbolic stdin and `advance` on `symfit-x86_64`, `CodexProposalHarness`, and
isolated candidate runtime validation) against a local synthetic Responses
provider with zero real model calls. Run the repeatable probes with host
permissions when an enclosing development sandbox prevents namespace creation:

```sh
python3 aci-evolution/aci_evolution/runner/probe_isolation.py \
  --mode command --codex /path/to/codex --codex-runtime /path/to/installed/codex/package

python3 aci-evolution/aci_evolution/runner/probe_isolation.py \
  --mode full --codex /path/to/native/codex-elf \
  --qemu-user build/symfit/x86_64-linux-user/symfit-x86_64
```

The `--mode full` probe confirmed: public-file reading, workspace writing,
denial of private sibling files, runtime symlink escapes, `/home/aci-controller`
credentials, `run_dir` artifact tampering, protected-file writes, and host
loopback networking; live MCP `start`/`send_bytes`/`advance`/`close` with zero
errors; unredacted token counts in `harness.jsonl` and `run-result.json`; and
optimizer candidate proposal + isolated runtime validation (38 tools at the
time, network-isolated). These probes make no real model calls and use no benchmark
sources or real credentials. The 38-tool count predates the category-scoped
MCP profiles and the system-mode tools; the current server exposes 15 tools in
the default `core` profile and 46 in `full` (see
[dynamiq/README.md](../dynamiq/README.md#tool-categories-and-profiles)).

The MCP worker requires a local systemd user manager reachable at
`/run/user/<uid>/bus`, with the cgroup v2 memory and PID controllers available.
Each worker runs in its own scope with an 8 GiB memory cap, zero swap allowance,
a 64-task limit, and the configured wall-clock limit. This lets the sanitizer
reserve its sparse virtual mappings while keeping memory use bounded across the
worker and its descendants. The scope must start successfully before the worker
runs. Bubblewrap exposes only the current run's artifacts and mounts the public
binary read-only. Prepare a fresh workspace if its ELF was copied by a runner
that removed the execute bit.

The host probe (2026-12-17) confirmed the effective memory, swap, and task caps. Dynamiq
initialized MCP, listed 38 tools (the full catalog at that time), and started and closed instrumented QEMU on
the synthetic `case_0001` fixture. The worker wrote four primitive API events.
The separate candidate validator also initialized the checked-in baseline
bundle and listed 38 tools in its own network-isolated namespace.

```sh
PYTHONPATH=aci-evolution python3 -m aci_evolution prepare-task \
  --public-task /tmp/aci-testcomp-dynamiq/public/case_0042 \
  --workspace /tmp/aci-baseline/case_0042
PYTHONPATH=aci-evolution python3 -m aci_evolution codex-baseline \
  --workspace /tmp/aci-baseline/case_0042 \
  --artifacts /tmp/aci-baseline/runs \
  --qemu-user build/symfit/x86_64-linux-user/symfit-x86_64 \
  --model <model-id> --run-id case_0042-baseline-001
PYTHONPATH=aci-evolution python3 -m aci_evolution grade \
  --public-task /tmp/aci-testcomp-dynamiq/public/case_0042 \
  --submission /tmp/aci-baseline/case_0042/answer/input.bin
```

Each run writes `harness.jsonl`, `stderr.log`, `dynamiq.jsonl`,
`final-message.json`, and `run-result.json` under the run artifact directory.
Token usage is captured when Codex reports it; the current Codex CLI interface
does not enforce `--token-budget`, so the run record marks that limit as
unenforced. Time and captured output are bounded by the harness.

For repeatable, bounded runs, `codex-batch --config CONFIG.json` reads a JSON
config with common `model`, `qemu_user_path`, `artifacts_dir`, `max_runs`, and
`runs` fields. Each run entry names a `task_id`, `run_id`, prepared `workspace`,
and trusted `public_task` directory. Runs execute sequentially, have no implicit
retries, and receive a separate `evaluation.json` record with the independent
grade when an answer exists. The top-level `batch.json` retains every attempt.

The MCP API log is written to the run artifact directory. Direct Python
`ScriptSession` calls log first to a hidden file in the solver workspace, then
the harness copies it into the run artifacts. Treat that script log as
potentially incomplete or tamperable by the analysis agent.

The frozen baseline interface bundle is under `interface/baseline/`; it adds
no tools to the current Dynamiq MCP catalog. Candidate bundles can add `aci_`
MCP tools via `aci_interface.mcp_tools()` and
`aci_interface.call_tool(name, arguments, session)`. The adapter preserves all
base Dynamiq tools. Interface hashes include the base MCP schemas and all files
in the selected bundle.

## Offline optimizer workflow

After a development-only baseline batch, build a bounded briefing and stage an
optimizer workspace. The optimizer sees only the selected interface bundle,
the briefing, and its prompt:

```sh
PYTHONPATH=aci-evolution python3 -m aci_evolution summarize-trajectories \
  --run-dir /path/to/run-001 --run-dir /path/to/run-002 \
  --output /tmp/aci-briefing.json
PYTHONPATH=aci-evolution python3 -m aci_evolution prepare-optimizer \
  --briefing /tmp/aci-briefing.json \
  --workspace /tmp/aci-optimizer-workspace
```

The explicit `propose-candidate` command launches a second Codex invocation.
`validate-candidate` checks the declared parent hash, exact changed-file list,
allowed subtree, symlink policy, Python syntax, and restricted imports. It can
materialize a runtime bundle without proposal metadata or candidate tests.
`decide-candidate` applies a fixed paired rule: accept a success gain only
without losing an incumbent success; otherwise require equal success and at
least 10% lower aggregate wall time with no guarded regression. Infrastructure
errors defer the decision. These commands do not run automatically as part of
ordinary tests.

The bounded controller is driven by JSON validated against
`configs/evolution.schema.json`. It requires nonempty, family-disjoint
`evolution`, `development_validation`, and `final_holdout` splits, and verifies
each declared family against the pinned task catalog. Run one to
three generations with `evolve --config CONFIG.json`; it checkpoints invocation
reservations and phase results in `evolution-state.json`. After evolution, run
`freeze-interface` explicitly. Only a separate `final-eval --config ...`
command reads held-out task entries; it writes a report and never changes the
selected interface. A family-disjoint 12/7/7 development partition is
available: loops plus three singleton families for evolution, recursive plus
loop-invariants for development validation, and array-patterns for holdout.
The concrete assignment is in `configs/pilot.example.json`; update its model
ID and public-task paths after building tasks in the configured work directory.
These sets are still small and uneven for a strong held-out comparison.

```sh
PYTHONPATH=aci-evolution python3 -m aci_evolution evolve --config pilot.json
PYTHONPATH=aci-evolution python3 -m aci_evolution evolve --config pilot.json --resume
PYTHONPATH=aci-evolution python3 -m aci_evolution freeze-interface \
  --state /path/to/evolution-state.json --output /path/to/frozen-interface
PYTHONPATH=aci-evolution python3 -m aci_evolution final-eval \
  --config pilot.json --state /path/to/evolution-state.json
```

The public tasks are written to `WORKDIR/public/case_0001` and
`WORKDIR/public/case_0042`; private build inputs, symbol-bearing ELFs and known
witnesses are written under `WORKDIR/private/`. Do not mount that directory in
a solver workspace.

## Current validation status

The offline ACI suite passes with ptrace available:

```sh
PYTHONPATH=aci-evolution python3 -m unittest discover -s aci-evolution/tests -v
```

The local Test-Comp Dynamiq smoke passed for `case_0042`: symbolic stdin found a
candidate, the Dynamiq session replay reached its target, and independent GDB
replay confirmed reachability of the public target. This is an orchestrated
`ScriptSession` smoke, not a model-agent run. Candidate runtime validation and
the MCP worker require bubblewrap namespaces. On hosts where namespace creation
is denied, they fail closed. Host-level namespace and full-harness `BubblewrapSandbox` synthetic probes now
pass on the current development host, as described above. The 26-task pilot
catalog (`catalog.json`) is small and several of its witnesses are simple enough
that static inspection may solve them without Dynamiq, so pilot results alone
are not evidence about interface quality.

Live model-agent evaluations have since been run on the harder catalogs and the
kernel benchmark (paired baseline vs. evolved A/B runs, autonomous evolution
generations, and one-shot final holdouts, mostly through the `agy` harness).
Their setup and results are recorded in
[DESIGN_AND_PROGRESS.md](DESIGN_AND_PROGRESS.md) (sections 3-14) rather than
repeated here.

An exploratory one-shot Dynamiq smoke on recursive `case_0062` returned
`not_found`. That smoke does not iteratively replay candidate seeds and is not a
tested-agent result; it indicates the current smoke helper is not a general
multi-branch solver.

## Current repository reuse points

- MCP entry point: `dynamiq/src/dynamiq/mcp_server.py` and
  `dynamiq/scripts/run_mcp_server.sh`.
- Python API: `dynamiq/src/dynamiq/session.py` (`AnalysisSession`) and
  `dynamiq/src/dynamiq/script_api.py` (`ScriptSession`).
- Existing operation/trace boundary: `AnalysisSession` delegates through
  `BackendAdapter`; trace events are normalized in `dynamiq/src/dynamiq/trace.py`
  and collected by the instrumented backends.
- Existing tests and build procedures are in `dynamiq/tests`,
  `dynamiq/README.md`, and `dynamiq/scripts/build_qemu_toolchain.sh`.
- `ScriptSession.write_stdin(data, symbolic=False|True)` is the concrete and
  symbolic stdin API. Existing live coverage is in
  `dynamiq/tests/test_live_solve_for.py` and
  `tests/symfit/interactive/ia_rpc_stdin_symbolic_smoke.py`.
- `benchmark/catalog.json` pins the Test-Comp commit, source hash, expected
  property verdict, wire format and trusted feasible witness. The witness stays
  in the private build output and is checked against the exact public ELF.

The harness itself does not modify Dynamiq or start a model session unless you
run an agent command. Workflows that proved out in evolution (`concolic_search`,
`probe_target`, `probe_kernel`, `kernel_concolic_search`) were later promoted
into `dynamiq/src/dynamiq/workflows/` by separate commits.

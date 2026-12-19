# SymFit + Dynamiq ACI Evolution: High-Level Design & Progress

## The Big Idea

Symbolic execution engines like **SymFit** and **Dynamiq** can solve binary reachability puzzles that are practically impossible to reverse-engineer by hand. Yet when an AI agent is given raw low-level symbolic execution tools, it often struggles: it burns dozens of turns manually stepping the debugger, hits timeouts, or gives up and falls back to reading disassembly (`objdump`).

**ACI (Agent-Computer Interface) Evolution** treats the tool interface itself — the higher-level commands and usage instructions sitting between the AI agent and Dynamiq — as something that can be **improved automatically through measurement**.

Rather than hand-tuning tools by guesswork, we run a disciplined, automated improvement loop:
1. **Run** the AI agent on a set of real binary-analysis tasks using the current tool interface.
2. **Summarize** how the agent used the tools (without showing any answers, binary internals, or task details).
3. **Evolve** a candidate interface: a separate optimizer agent reads only those high-level usage patterns and proposes cleaner workflow tools or clearer instructions.
4. **Verify** the candidate in a strict side-by-side test on *unseen* tasks, keeping it only if it genuinely solves more tasks (or solves the same tasks noticeably faster) without breaking anything or skipping Dynamiq.

---

## Core Design Principles

- **Real, non-trivial benchmarks only**: All 12 benchmark challenges come from real, stripped, compiler-optimized (`-O2`) programs from **Test-Comp 2026** — spanning constraint-satisfaction puzzles, protocol state machines, and product-line control logic. None can be solved by trivial guesses, and the hardest ones are infeasible to solve by static disassembly alone.
- **No leakage, no cheating**: Tasks are split into three completely separate groups by program family:
  - **Evolution set (4 tasks)**: used to observe agent behavior and inspire interface improvements.
  - **Validation set (4 tasks)**: unseen families used to accept or reject each new interface.
  - **Final holdout set (4 tasks)**: kept completely untouched until the end for one final, unbiased check.
- **Independent grading**: An outside debugger replays the agent's submitted input against the real binary to confirm whether the target location was actually reached.
- **Safe sandboxing**: Every proposed tool extension is checked statically and tested inside a network-isolated sandbox before it is ever evaluated.

---

## What We Have Accomplished

### 1. Fixed Real Engine & Tooling Bottlenecks
Live agent runs exposed real bugs in SymFit and Dynamiq that we tracked down and fixed:
- **Disassembly crashes**: Added support for modern Intel CET instructions and safe memory-boundary reads so disassembling target code no longer fails.
- **Multi-minute hangs**: Fixed blocking waits when a target program pauses on empty input or enters an infinite loop, cutting 30–65 second stalls down to ~2 seconds.
- **Slow restarts**: Sped up tearing down and restarting target processes by roughly 14×, making multi-step automated solving practical.
- **Symbolic tracking & crash handling**: Fixed missing x86_64 flag taint propagation and ensured fatal crashes pause cleanly so constraints can still be inspected.
- **Reliable extension plumbing**: Fixed tool result formatting, session wrapping, parallel task execution, and automatic safeguards that reject broken or bypassed tool interfaces.
- **Eliminated duplicate Z3 solves in SymFit**: Found and fixed a bug in SymFit's RPC handler (`linux-user/ia-rpc.c` and `symsan/solvers/z3.cpp`) that was invoking Z3 **twice** on every path-constraint solve (even on UNSAT queries) and skipping assumption copying on UNSAT. Pre-allocating a result buffer eliminated ~50% of redundant solver work across the board.
- **Small-value Z3 model refinement**: Added bounded `push()`/`pop()` small-model refinement in `symsan/solvers/z3.cpp` (`try_minimize_small_model`, opt-out via `SYMFIT_DISABLE_SMALL_MODEL=1`) so when Z3 solves variable-length or struct-size constraints (e.g., `0 < len < 200` or `malloc(size)`), it prefers compact counts (`1`–`4`) rather than arbitrary large integers (`136`, `160`, `8192`, `0x8000000000000000`).
- **Interactive branch-recording cap in Symsan (`54c44dec04`)**: Found that Symsan's `__taint_trace_cond` / `__taint_trace_cmp` stopped recording branch directions after `MAX_BRANCH_COUNT = 16` hits per PC even in interactive mode (`solve_on_branch == false`), while QEMU still pushed those branches into the constraint ring buffer—causing every loop or recursive state machine (>16 visits) to fail with `failed to recover branch direction for label`. Raising the interactive recording cap to `4096` turned the 928-function Fuzzle 30×30 maze from **0/12 SAT (100% errors, 2 edges)** into **128/128 SAT (0 errors, 35 edges)**.
- **Stdin EOF handling & error telemetry in concolic workflows (`54c44dec04`)**: `concolic_search` and `probe_stdin` previously left the target's stdin pipe open after writing the seed buffer, causing programs that read until EOF or past `input_length` (BusyBox, Fuzzle, AWS) to stall for the full `step_timeout` (3–5s) every iteration. Closing stdin after `write_stdin` cut per-iteration runtime **29×–73×** (`2.80s → 0.096s` on Fuzzle 30×30; `5.0s → 0.068s` on AWS), and separating `solve_errors` from `unsat_solves` stopped engine errors from being silently masked as UNSAT.
- **Sound symbolic `movcond` (`cmov*`) lowering in SymFit (`24412045a2`)**: Found that `tcg/tcg-op.c`'s `tcg_gen_movcond_i32` / `tcg_gen_movcond_i64` concretely picked symbolic operand labels (dropping branchless `-O2` `cmov` conditions like `abs()`/`min()`/`max()`) and even zero-extended signed 32-bit comparisons. Lowering symbolic-mode `movcond` to a branchless bitwise select (`mask = -setcond(cond, c1, c2); ret = (v1 & mask) | (v2 & ~mask)`) preserves exact symbolic `ITE` semantics with zero extra path splitting—turning NP-hard XCSP `AllInterval-007` and `AllInterval-009` from **0% (35s timeout / 200 iters)** into **4.23s (22/22 SAT)** and **6.78s (34/34 SAT, 0 UNSAT)** while keeping Hard Suite v2 at **12/12 in 53.47s**.

### 2. Built the End-to-End Automated Evolution Loop
- Integrated the Antigravity CLI agent harness with isolated sandboxes, parallel evaluation across tasks, hierarchical tool-call logging, and strict anti-leak reporting.
- Verified the entire evolution framework with 38 automated unit tests (plus 75 Dynamiq MCP/workflow tests).

### 3. Proved That Better Interfaces Dramatically Unlock Symbolic Execution
- **Proving the ceiling**: Before letting evolution run on its own, we tested a clean single-call concolic search tool on the unseen validation set. Solve rate jumped from **2/4 to 4/4 (100%)**, total time dropped by **70%**, tool calls dropped by **89%**, tokens dropped by **52%**, and the agent used **zero** static disassembly (`objdump`).
- **Autonomous Generation 1 (Accepted)**: Starting from raw baseline tools, the optimizer independently invented a bounded concolic search workflow and a single-call probing tool. On unseen validation tasks, pass rate rose from **1/4 to 2/4**, token use dropped **55%**, tool calls dropped **72%**, errors dropped to **zero**, and static disassembly fallbacks dropped to **zero**.
- **Autonomous Generation 2 (Accepted)**: On the evolution tasks, Gen 1's tools already solved **4/4**. The Gen 2 optimizer spotted redundant solver work and early stop limits, and autonomously added branch-history locking and parallel patch merging. On the unseen validation set, it solved the stateful control challenges **5× faster** (cutting solving time from ~54s down to ~11s) and reduced overall wall time by **13%**.
- **Autonomous Generation 3 (Accepted — 4/4 Validation Pass Rate)**: After we surfaced leak-free telemetry on oversized tool arguments and retries, the Gen 3 optimizer autonomously replaced the text-only seed default with compact binary-zero seeding (`input_length` + `fill_byte=0`), added patch/resume options, and fixed premature search exhaustion on coupled branches. On the unseen validation set, pass rate jumped from **2/4 to 4/4 (100%)** and total wall time dropped another **21%** (down to 464s — **41% faster than baseline** while quadrupling solve rate from 1/4 to 4/4). Three of the four tasks — including an 800-byte $2^{200}$ constraint puzzle (`aim-200`) solved in **21 seconds** — were solved purely through SymFit + Dynamiq with zero static disassembly.

- **One-Shot Final Holdout Evaluation (Untouched Program Families)**: Comparing the frozen Generation 3 interface directly against the pure baseline on 4 completely unseen challenges (`AllInterval` permutation puzzles and `eca-rers2012` obfuscated state machines):
  - Both arms solved **4/4** with zero infrastructure errors, while the evolved interface cut total tokens by **22%** and top-level tool calls by **70%**.
  - On the `AllInterval` puzzles, the baseline could not make progress with raw Dynamiq tools and fell back to `objdump` on **all 4/4** tasks. In contrast, the evolved interface solved **both** `AllInterval` challenges purely with SymFit + Dynamiq (**zero `objdump`**), finishing **20–41% faster** and using **43–58% fewer tokens**.
  - On the deep interactive `eca-rers2012` state machines, blind concolic search explored for ~70–95s before handing back to the agent to finish — highlighting where future symbolic guidance (such as state-aware or target-directed search) can push further.
- **Realistic Schema-Free & Neutral-Prompt Evaluation + Autonomous Generation 4 (Accepted)**:
  - We stripped input-length and field-type hints from `task.json` (`exact_bytes: null`) and switched to neutral prompts that let the agent inspect the binary first and decide freely whether to use Dynamiq.
  - Under neutral prompts, the agent skipped raw Baseline Dynamiq on **3/4** tasks (and timed out on the 1 task where it tried it). With **Autonomous Generation 4** — which independently introduced local-window branch deduplication, edge-novelty prioritization past deep constraint windows, adaptive single-flip branching, cached SAT reuse, and balanced "inspect briefly first, then pick the best workflow" guidance — the validation pass rate rose from **3/4 to 4/4 (100%, 0 timeouts, 0 errors)**, total wall time dropped **35%** vs. Gen 3 (**402s** vs. **555s** for Baseline — **28% faster than `objdump` + Python Z3**), and total tokens dropped **25%** vs. Baseline (`382k → 285k`). On `aim-200`, the agent inspected the binary for ~3 seconds to find the 800-byte input length and failure address, then solved the entire $2^{200}$ puzzle in **one 20-second `aci_concolic_search` call**.

### 4. Real-World Hard Suite v2 & Autonomous Generation 5
- **New 12-task real-world stripped `-O2` benchmark** (schema-free, neutral prompts, 6 disjoint Test-Comp 2026 families): real **GNU Coreutils v9.5** units (`seq`, `relpath`, `getlimits` — 26–30 functions, `malloc`, pointer/string loops), real **Amazon AWS C Common** library harnesses (`aws_array_list`, `aws_byte_buf` — 15–28 KB `.text`, **155–252 functions**, structs, heap allocators), and deep `eca-rers2012` state machines.
- **Real-world bottleneck discovery**: Auditing raw traces revealed that when programs pass symbolic sizes to `malloc()`, glibc internal heap-binning branches (`0x400090xxxx`), literal `"true"` tautologies, and duplicate-label constraints polluted the solver — causing Gen 4 to spend 79% of its solves on UNSAT and synthesize petabyte-sized allocations.
- **Autonomous Generation 5**: After surfacing leak-free constraint diagnostics (`shared_lib_pc_constraints`, `tautology_constraints`, `duplicate_label_in_trace_constraints`, UNSAT/edge-yield counts) in the optimizer briefing, Gen 5 autonomously added shared-library constraint filtering (with automatic fallback), tautology filtering, per-trace duplicate-label deduplication, a persistent-UNSAT PC circuit-breaker, and edge-diversity frontier scoring.
  - **Deterministic direct-SymFit benchmark (all 12 real-world binaries, zero-seed blind)**: Solve rate jumped from **6/12 → 8/12** (turning both `coreutils/relpath_match` and 155-function `aws_array_list_push_back` from misses into passes, solving `aws_array_list_push_back` in **1.38s**!), with **2.5×–4.5× speedups** on every Coreutils binary and **zero regressions**.
  - **One-Shot Untouched Final Holdout (`coreutils/getlimits` ×2 + 252-function `aws_array_eq_c_str` / `aws_byte_buf_cat`, neutral prompts, schema-free)**: Gen 5 solved **4/4** with **4/4 voluntary Dynamiq use** (vs. Baseline's 2/4), finishing **31.8% faster** overall (**351.6s vs. 515.7s**, faster on every single task) and using **42–44% fewer tokens** on the 250-function AWS binaries. On `aws_byte_buf_cat`, Gen 5 filtered 24 library + 4 tautology + 16 duplicate-label constraints and solved the entire 250-function binary in **0.80 seconds (4/4 SAT, 0 UNSAT)**.

### 5. Promoted into Dynamiq & 12/12 Real-World Zero-Seed Milestone
- Archived verified evolved bundles in `aci-evolution/interface/evolved-gen4/` and `aci-evolution/interface/evolved-gen5/`.
- Promoted Generation 5's `concolic_search` and `probe_stdin` directly into Dynamiq's core MCP server (`dynamiq/src/dynamiq/workflows/concolic.py` and `mcp_server.py`, with `DYNAMIQ_MCP_PRIMITIVES_ONLY=1` opt-out for pure-primitive experiments) and consolidated agent guidance into `dynamiq/skills/dynamiq-mcp/SKILL.md`.
- Combined **SymFit's Z3 small-model refinement** with a **dual-queue Exploit + Shallow-Explore scheduler** (interleaving shallow deferred continuations, lifting shorter branches that discover genuinely new CFG edges, prioritizing unseen opposite branch outcomes, and soft-deprioritizing never-SAT PCs).
  - **Result**: Deterministic zero-seed blind solving across all **12 real-world `-O2` stripped binaries** jumped from **6/12 (Gen 4) → 8/12 (Gen 5) → 12/12 (100%!)** using default budgets — solving all **6/6 GNU Coreutils v9.5** units (`0.60s–5.21s`), all **4/4 155–252-function Amazon AWS C** harnesses (`0.62s–13.4s`, turning `aws_array_list_copy` from a 302s timeout into a fast blind solve), and both **2/2 6,100-instruction `eca-rers2012/Problem02`** state machines (`12.2s` and `14.1s`)!

### 6. Real-World Hybrid Hard Suite v3 (`eedec7b0b7`) & Live Hybrid A/B Evaluation
- Curated a 6-family, stripped `-O2`, schema-free Test-Comp 2026 **Hybrid Hard Suite v3** (`realworld_hard_v3_catalog.json`, 6/6 GDB-verified witnesses, 0/6 zero-control, 0/60 random-control, 0 string leaks) spanning 6 distinct real-world regimes where blind concolic alone fails on 5/6:
  - `xcsp/AllInterval-009` (NP-hard `cmov` CSP; solved by SymFit in **6.78s** after the `movcond` fix),
  - `coreutils-v9.5/relpath_bof` (hybrid length framing),
  - `busybox-1.22.0/od-3` (77 functions, 22 KB `.text`, real `strchr("FDL", '\0')` out-of-bounds bug),
  - `fuzzle-programs/01_fuzzle_30x30` (928 functions, 136 KB `.text` call-graph maze),
  - `eca-rers2018/Problem12` (260 functions, 293 KB `.text` reactive state machine),
  - `floats-cdfpl/newton_1_4` (IEEE-754 SSE2 floating-point, where SymFit currently emits `0` constraints).
- **Live Paired Head-to-Head Evaluation (`baseline` vs. `dynamiq-v3`, neutral prompts, `gemini-4-neon-medium`)**:
  - Both arms solved **5/6** (each hit 1 transient provider `exit 3` filter error on different tasks; **10/10** completed runs passed, including `dynamiq-v3` solving the 77-function stripped BusyBox `od-3` binary).
  - `dynamiq-v3` used **4.7% less total wall time** (`744.7s` vs. `781.1s`), **6.3% fewer total tokens** (`530.3k` vs. `566.1k`, including **-8.6%** on `relpath_bof` and **-20.0%** on `newton_1_4`), and achieved **2× higher voluntary Dynamiq adoption** (`4/6` vs. `2/6`, with `baseline` performing `0` symbolic solves while `dynamiq-v3` combined static framing analysis with `aci_concolic_search` — 121 runs / 88 Z3 solves on `Problem12` — and single-call `aci_probe_stdin` verification).

### 7. CFG-Guided Search, Mid-Execution Buffer Symbolization, SSE2 Floating-Point Support & Hard Suite v4
- **Static CFG edge-distance guidance (`295028a865`)**: Added lightweight `objdump`-based inter-procedural and intra-function CFG reverse-BFS distance maps inside `concolic_search` (`cfg_guidance: true`), plus earliest self-loop exit so repeated cell loops break out on iteration 1 instead of exhausting stdin.
  - Stripped 928-function `fuzzle/30x30` went from timing out at `>60s` to solving in **7.76s (38 iterations, 37/37 SAT)**; 1,628-function `fuzzle/40x40` solves in **10.64s (51 iterations, 50/50 SAT)**; Hard Suite v2 stayed **12/12 in 50.02s**.
- **Mid-execution intermediate-buffer symbolization (`295028a865`)**: Added guest memory writing (`write_memory` / `mem_write` RPC + upgraded 4096-byte `symbolize_memory` with `base_offset`) and `symbolize_at_address` / `symbolize_buffer_register` / `symbolize_length` support in `concolic_search`. Instead of trying to symbolically invert a checksum or decompression library from stdin, the workflow runs concretely past the decoder, marks the decoded intermediate guest buffer symbolic, solves the inner program logic, and returns `solved_buffer_hex` for re-encoding or re-checksumming.
- **SSE2 IEEE-754 floating-point symbolic propagation in SymFit (`8f9d28ddd6`)**: Instrumented x86-64 SSE/SSE2 scalar, packed, bitwise (`pxor`/`pand`/`por`), conversion (`cvt*`), and comparison (`comiss`/`ucomiss`/`comisd`/`ucomisd`) helpers in SymFit and added Z3 IEEE-754 FPA (`z3_fpa`) serialization with automatic `QF_BV` vs. `QF_FPBV` solver selection and FP DAG memoization (zero impact on integer benchmarks).
  - Solves real Test-Comp 2026 IEEE-754 benchmarks directly through SymFit + Z3: `float-benchs/cast_float_ptr` (**0.43s**, mixed BV + `double` NaN/endianness bug, GDB-verified) and `neural-networks/avgpool_1_unsafe` (**0.32s**, subnormal underflow `-4.789e-41f`, GDB-verified), and captures full FP constraints on `floats-cdfpl/newton_1_4` (previously 0).
- **Real-World Hard Suite v4 (`realworld_hard_v4_catalog.json`)**: Curated 6 stripped `-O2`, schema-free, GDB-verified real-world tasks (**0/6** zero-control, **0/60** random-control, **0** string leaks) spanning all new regimes:
  1. `h4_0001`: Real `zlib` IEEE CRC32 checksum envelope + `xcsp/AllInterval-009` (blind stdin fails; mid-execution buffer solves in **7.94s**, GDB-verified).
  2. `h4_0002`: Real `zlib` DEFLATE `uncompress()` envelope + `aws-c-common/aws_array_list_push_back` (blind stdin fails; mid-execution buffer solves in **1.84s**, GDB-verified).
  3. `h4_0003`: Real RFC 4648 Base64 decoder envelope + `busybox-1.22.0/od-3` (blind stdin fails; mid-execution buffer solves in **2.90s**, GDB-verified).
  4. `h4_0004`: Real OpenBSD 6.2 kernel networking `if_etherip` (124 functions; direct solve in **0.77s**, GDB-verified).
  5. `h4_0005`: Real IEEE-754 `double` `float-benchs/cast_float_ptr` (direct SSE2 FPA solve in **0.43s**, GDB-verified).
  6. `h4_0006`: Stripped 928-function `fuzzle/30x30` call-graph maze (direct CFG-guided solve in **7.76s**, GDB-verified).

### 8. SSE2 String-Op Taint, Pipe-Deadlock Fix, Hard Suite v4 Paired A/B & Autonomous Evolution
- **SSE2 packed string-op taint & linear `Ctz` (`472222fd28`)**: Instrumented `pcmpeqb`/`w`/`l`, `pcmpgtb`/`w`/`l`, `pminub`/`pmaxub`, `pmovmskb`, `punpck*`, `pshufd`, and `pshufb` in SymFit and added a dedicated linear `Ctz` (`bsf`/`tzcnt`) opcode in Symsan's Z3 solver. Live glibc SSE2 `strlen`/`memcmp` solves in **0.61s**, exact symbolic taint propagates through glibc `strchr`, and full Dynamiq tests reached **301 passed, 0 failed**.
- **System-wide stderr/stdout pipe deadlock fix (`a1a4297ebf`)**: Live `h4_0006` (`input_length=910`) trajectories uncovered a real SymFit + Dynamiq deadlock: unconditional `[DIAG-LOAD-L2-ZERO]` debug spam in Symsan filled the un-drained 64 KB `stderr` pipe at 706 symbolic bytes, blocking the guest CPU thread in `write(2)` while holding `SolverLock` and stalling every subsequent RPC for 30s (`95.4s` total). Gating Symsan diagnostics behind `SYMSAN_DIAG` and adding a bounded background `select()` drainer thread to `QemuUserProcessRunner` eliminated the deadlock—turning `h4_0006` (`input_length=910–1024`) from a 95s hang into a **13.2s** live solve (**38 iterations, 37/37 SAT, 0 errors**).
- **Hard Suite v4 Live Paired A/B (`baseline` vs. `dynamiq-v3`, neutral prompts, `gemini-4-neon-medium`)**:
  - `dynamiq-v3` achieved **6/6 GDB-verified witnesses** (`5/6` voluntary Dynamiq adoption, **0 MCP errors** across 17 calls) and beat `baseline` on every task where both completed cleanly (`-9%` to `-39%` wall time, `-4%` to `-53%` tokens—including **127.6s / 68.7k tokens** vs. **207.5s / 146.0k tokens** on `zlib`+AWS `h4_0002`, **3 vs. 19 MCP calls** on OpenBSD `h4_0004`, and turning Base64+BusyBox `h4_0003` from a timeout failure into a GDB pass).
  - On stripped 928-function `h4_0006` post-fix, the agent voluntarily invoked `aci_concolic_search(input_length=1024, cfg_guidance=true)` and solved the full task in **99.98s** (`13.24s` inside `concolic_search`) vs. **207.84s** when falling back to static disassembly (**2.08× faster**).
  - In targeted tests on `h4_0002` (`zlib` DEFLATE + 155-fn AWS), the agent also voluntarily used `symbolize_at_address` + `symbolize_buffer_address` to bypass `uncompress()` and solve the inner logic in **1.69s**.
- **Autonomous ACI Evolution on Hard Suite v4 (Generation 1, incumbent = `dynamiq-v3`)**:
  - Starting from `dynamiq-v3` with disjoint splits (`evolution`: `h4_0002`/`h4_0003`; `development_validation`: `h4_0001`/`h4_0006`; `final_holdout`: `h4_0004`/`h4_0005`), the optimizer proposed adding a third workflow (`aci_staged_concolic_search`), declarative seed builders (`seed_struct`/`seed_lines`), and `probe_lengths` sweeps (42 tools total).
  - On paired unseen validation (`h4_0001`, `h4_0006`), the leaner `dynamiq-v3` incumbent decisively outperformed the heavier candidate (**2/2 PASS in 159.8s, 2 MCP calls, 0 errors** vs. **2/2 PASS in 267.4s, 0 MCP calls**—the bloated tool surface caused the agent to skip Dynamiq on `h4_0006` and run **+67% slower**). The preregistered acceptance gate cleanly rejected the regression and preserved `dynamiq-v3`.

---

## What's Next

1. **Even harder nonlinear FP & multi-layer protocol targets** (e.g., hybrid numerical-root-finding + symbolic refinement for high-degree rational FP formulas like `newton_1_4`, and multi-layer network packet/protocol parsers).
2. **Targeted, schema-minimal refinements** informed by the v4 evolution run (keeping the 2-tool workflow surface lean while exploring optional compact diagnostics or lightweight mid-execution buffer helpers without bloating the MCP tool schema).

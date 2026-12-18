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

### 2. Built the End-to-End Automated Evolution Loop
- Integrated the Antigravity CLI agent harness with isolated sandboxes, parallel evaluation across tasks, hierarchical tool-call logging, and strict anti-leak reporting.
- Verified the entire evolution framework with 36 automated unit tests.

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

### 4. Promoted into Dynamiq
- Archived the verified Generation 4 evolved bundle in `aci-evolution/interface/evolved-gen4/`.
- Promoted `concolic_search` and `probe_stdin` directly into Dynamiq's core MCP server (`dynamiq/src/dynamiq/workflows/concolic.py` and `mcp_server.py`, with `DYNAMIQ_MCP_PRIMITIVES_ONLY=1` opt-out for pure-primitive experiments) and updated `SKILL.md` and `LLM_PLAYBOOK.md` with balanced workflow guidance.

---

## What's Next

1. **Test on harder real-world binaries** — multi-function, pointer-heavy, hashing, or obfuscated programs where lifting `objdump` into a short Python script doesn't work.
2. **Explore target-directed / state-aware concolic heuristics** for deep interactive state machines like `eca-rers2012` where blind frontier search still falls back.

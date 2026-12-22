# Kernel-module reachability benchmark (system mode)

The system-mode counterpart of the user-mode Test-Comp benchmark. Each task is the
**same Test-Comp program and goal** (reach `reach_error`), running inside a small
Linux kernel module instead of a user process. Tasks are worded as test-input
generation for code running in a local VM. There are no exploit, crash or
privilege goals, so agents don't refuse them as security work.

## Layout
| File | Purpose |
|---|---|
| `kconfig.fragment`, `build_kernel.sh` | Minimal x86_64 6.6 LTS guest kernel (tinyconfig + serial, initramfs, modules, kallsyms, `nokaslr`, UP, frame pointers). Builds in ~20 s into `external/kernel-bench/` (untracked). |
| `module/tc_harness.c` | Kernel harness: `/dev/target` misc device. A single `write()` becomes the program's `__VERIFIER_nondet_*` stream (same little-endian encoding as the user adapters). Includes setjmp-based handling of `abort`/`exit`/input exhaustion, a tiny libc surface, an optional crc32 envelope, and kernel FPU wrapping for float tasks. `read()` returns `status=<reached|returned|aborted|exited|input_exhausted|bad_envelope> code=N`. |
| `module/tc_prog_shim.c` | Float/double nondet wrappers compiled with the program's flags. |
| `rootfs/init`, `rootfs/feed.c` | Busybox initramfs init and the `feed` helper (`feed <hex>` or `feed -f file`). With `/input.bin` present, init replays it once and exits the VM (used by the grader). |
| `build_tasks.py` | Builds tasks from the existing catalogs: source transforms (diagnostic file name, goal hook at `reach_error` entry, TLS removal), freestanding `-O2 -mcmodel=kernel` program object, module link, stripped public module, per-task initramfs, `task.json`, and witness + zero-input negative-control replay in a fresh VM. |
| `dynamiq_smoke.py` | Drives one task with today's Dynamiq system tools (boot → module base → goal breakpoint → feed witness → ring-0 hit; `--symbolic` also symbolizes the input buffer). |
| `sweep_concolic.py` | Runs `kernel_concolic_search` from all-zero seeds across any split (`smoke`, `evolution`, `validation`, `holdout`) and independently grades every solved input in a fresh VM. |
| `eval_ab.py` | Paired A/B agent evaluation harness (`baseline` primitives vs `evolved` `probe_kernel` + `kernel_concolic_search`), tracking independent grading, tool/Dynamiq calls, tokens, wall time, and LLM refusal rate (`--dry-run` supported). |

## Usage
```sh
aci-evolution/benchmark/kernel/build_kernel.sh
cd aci-evolution/benchmark
python3 kernel/build_tasks.py --catalog hard_catalog.json --validate      # -> external/kernel-bench/tasks
python3 kernel/dynamiq_smoke.py ../../external/kernel-bench/tasks hard_0001
```

## Public task contract (`public/<task_id>/task.json`)
- `goal`: `{module: "target", section: ".text", offset}`. The runtime address is `/sys/module/target/sections/.text` + offset.
- `input`: one `write()` to `/dev/target`, `max_bytes`, `schema_free`.
- `vm`: kernel, initrd, append and qemu args; shell prompt `/ # `.
- Artifacts: stripped `target.ko`.

## Grading
`build_tasks.replay()` boots a fresh VM with the submission appended as `/input.bin`. It reports success when the harness records the goal hook (`status=reached`). The goal hook is a single call inserted at `reach_error` entry, the same role as the user-mode breakpoint at `reach_error`.

## Known gaps
- Adapters `zlib` and `base64` are not ported yet (`h4_0002`, `h4_0003`).
- Programs that need real stdio/files (`busybox od`) are excluded.
- Programs whose witnesses depend on libc behavior the shims don't model may diverge (`rw_0011`). The `--validate` report flags these.

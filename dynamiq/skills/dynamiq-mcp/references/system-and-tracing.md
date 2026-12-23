# System-Mode VMs & Tracing (`system` Category)

**MCP tools (9):** `start_system`, `probe_kernel`, `kernel_concolic_search`, `snapshot_save`, `snapshot_load`, `trace_start`, `trace_stop`, `trace_status`, `trace_get`  
**Enable:** `enable_tools {"categories":["system"]}` mid-session, `--categories debug,system`, or `--profile full`.

## Recommended System-Mode Solving Workflow
When solving reachability / test-input generation inside a VM, **do not spend many turns manually reverse-engineering large constraint logic with `objdump`/Python**. Instead:
1. **Brief static lookup (1–3 shell commands):** inspect symbols/disassembly only enough to identify (a) the input length/framing, (b) the entry point (`symbolize_at`, e.g. `"mod:entry"` or `"mod+0x..."`) where the guest input buffer is populated in memory, and (c) the buffer address expression (`symbolize_buffer`, e.g. `"rdi"`, `"rsi"`, `"[rsp+0x8]"`, or `"[mod:buf_sym]"`).
2. **Launch & boot:** call `start_system` with explicit `cwd` (so relative `-kernel`/`-initrd` paths resolve) and `modules` (if analyzing a host module, enabling automatic CFG guidance and symbol relocation), then `advance {"mode":"continue", "wait_for":"<prompt>", "timeout":20.0}`. (If the guest image already loads the module at boot, do not re-run `insmod`.)
3. **Verify & solve:** run one quick `probe_kernel` to confirm `symbolize_at` hits and records `constraint_count > 0`, then hand off to `kernel_concolic_search` with `trigger_command`, `target_addresses`, `symbolize_at`, `symbolize_buffer`, and `input_length`. For stateful targets, attach a 1M scratch `qcow2`, call `snapshot_save {"name":"booted"}` after boot, and pass `snapshot_id: "booted"`.

## Full-System QEMU VMs (`start_system`)
- Launch with explicit QEMU args, e.g.:
  `start_system {"arch":"x86_64", "qemu_args":["-kernel","bzImage","-initrd","rootfs.cpio","-append","console=ttyS0 nokaslr","-nographic","-S"]}`
- **Boot & serial console workflow:**
  - Include `-nographic` or `-serial stdio` in `qemu_args` to interact with the guest serial console.
  - Boot or wait for a prompt cleanly with `advance {"mode":"continue", "wait_for":"$ ", "timeout":20.0}` — this resumes the VM, captures serial output, and pauses automatically once the marker appears (or after the timeout slice).
  - Send guest shell commands concretely with `send_bytes {"data":"...\n", "symbolic":false}` (or `send_line` when `debug_extra` is enabled).
- **Single-call kernel probing (`probe_kernel`):**
  - Prefer `probe_kernel` over manual `bp_add` + `send_bytes` + `advance` + `symbolize_mem` loops once the VM is booted (or pass `snapshot_id` to restore a booted snapshot first).
  - Supports hex addresses, `module+0xoffset` (e.g. `"target+0x5f0"`), `module:symbol`, and bare kernel symbols for `target_addresses`, `avoid_addresses`, and `symbolize_at`.
  - Pass `symbolize_at` + `symbolize_buffer` (register, `reg+off`, or `[ptr]`/`[mod:sym]` deref) + `symbolize_length` (int, register, or `[mod:sym]`) and/or `symbolize_register` to automatically taint kernel inputs and return collected path constraints, registers, backtrace, and serial output in one call.
- **Automated kernel SMT search (`kernel_concolic_search`):**
  - Iteratively runs `trigger_command` (substituting `{input_hex}`), breaks at `symbolize_at`, symbolizes `symbolize_buffer` (or `symbolize_register`), collects per-iteration path constraints, and solves negated branches with Z3 until any `target_addresses` breakpoint is reached (directed mode). Omit `target_addresses` (or pass `[]`) to run **coverage mode**, maximizing unique edges and returning a deduplicated `corpus` + runtime indirect edges.
  - Pass `snapshot_id` for stateful drivers so each iteration starts from a clean booted snapshot; omit `snapshot_id` for stateless device triggers to run directly in the booted VM.
- **VM snapshots (`snapshot_save`, `snapshot_load`):**
  - Save once after boot (`snapshot_save {"name":"booted"}`) and restore (`snapshot_load {"snapshot_id":"booted"}`) between experiments to skip reboot latency.
  - QEMU `savevm` requires at least one writable `qcow2` drive attached to the VM. For diskless `-kernel`/`-initrd` guests, create a tiny scratch image (`qemu-img create -f qcow2 snap.qcow2 1M`) and attach it with `-drive file=snap.qcow2,format=qcow2,if=virtio` (or `if=ide`).
- **Kernel symbols, modules, and backtraces:**
  - Optionally pass `vmlinux`, `system_map`, and/or `modules` (dict `{name: "/path/to/mod.ko"}` or list of `.ko` paths) to `start_system`; sibling `vmlinux` / `System.map` next to `-kernel` are auto-detected.
  - Once booted to a shell prompt, `bp_add {"module":"target", "offset":"0x5f0"}`, `bp_add {"symbol":"target_main"}`, `syms`, and `maps` automatically query `/proc/modules`, `/sys/module/*/sections/*`, and `/proc/kallsyms` over serial and cache the result (no manual `cat /sys/module/...` needed).
  - `bt` detects 64-bit/32-bit system mode automatically and passively symbolizes frames from cached kernel and module symbols without resuming the VM.
- **Kernel inspection & symbolic analysis:**
  - Read or patch physical memory with `address_space: "physical"` on `mem` / `mem_write` (virtual addresses walk guest page tables passively without faulting).
  - Inspect privileged CPU state via `regs` (`cr0`..`cr4`, `cpl`, `cs`, `ss`, `fs_base`, `gs_base`, `kernelgsbase`, `efer`, `rflags` on x86-64; `ttbr0_el1`, `ttbr1_el1`, `tpidr_el0`, `tpidr_el1`, `vbar_el1`, `el` on AArch64).
  - Kernel breakpoints from `bp_add` are persistent and armed in the VM. They fire on any `advance {"mode":"continue"}`, including `wait_for` serial waits (`stop_reason: "breakpoint"`), and continuing from the breakpoint PC does not re-trap. Restrict a breakpoint with `privilege` (x86 CPL: `0` kernel, `3` user; AArch64 EL) and/or `root` (the `cr3`/`ttbr0_el1` value from `regs`) to stop in one process only.
  - `symbolize_mem` accepts up to 64 KiB in one call in system mode (4096 bytes in user mode). Above 256 bytes the per-byte label list is omitted (`bytes_omitted: true`).
  - When using symbolic taint inside a live OS kernel, enable `symbolic` and use `constraint_pc_filter` (an **exclusion** denylist) to suppress noisy address ranges such as unrelated kernel IRQ/allocator helpers while keeping the target module symbolic.

## Execution Tracing (`trace_*`)
- Start basic-block tracing with `trace_start` (only basic-block tracing is supported: user mode rejects other `event_types` and address-range filters, system mode ignores them), inspect state via `trace_status`, stop with `trace_stop`, and retrieve recorded entries with `trace_get`.

## Complex External Harnesses
- For multi-file or custom-protocol harnesses requiring scripted replay adapters, see the sibling skill [dynamiq-scripting/SKILL.md](../../dynamiq-scripting/SKILL.md) and its `solve_for` helper.

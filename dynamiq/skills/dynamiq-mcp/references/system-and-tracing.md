# System-Mode VMs & Tracing (`system` Category)

**MCP tools (5):** `start_system`, `trace_start`, `trace_stop`, `trace_status`, `trace_get`  
**Enable:** `enable_tools {"categories":["system"]}` mid-session, `--categories debug,system`, or `--profile full`.

## Full-System QEMU VMs (`start_system`)
- Launch with explicit QEMU args, e.g.:
  `start_system {"arch":"x86_64", "qemu_args":["-machine","pc","-display","none","-S"]}`
- Read physical memory via `mem {"address":"0x7c00", "size":4, "address_space":"physical"}`.
- System mode communicates via VM serial/devices rather than Dynamiq Linux-user stdin (`send_bytes` / `close_stdin`).

## Execution Tracing (`trace_*`)
- Start basic-block or branch tracing with `trace_start`, inspect state via `trace_status`, stop with `trace_stop`, and retrieve recorded entries with `trace_get`.

## Complex External Harnesses
- For multi-file or custom-protocol harnesses requiring scripted replay adapters, see the sibling skill [dynamiq-scripting/SKILL.md](../../dynamiq-scripting/SKILL.md) and its `solve_for` helper.

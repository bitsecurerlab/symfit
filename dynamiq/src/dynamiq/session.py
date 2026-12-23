from __future__ import annotations

import os
import secrets
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

from .annotations import Annotation
from .backends.base import BackendAdapter
from .errors import InvalidStateError, SessionTimeoutError, UnsupportedOperationError
from .kernel_symbols import (
    KernelSymbolCache,
    build_module_query_command,
    discover_kernel_files,
    normalize_module_name,
    parse_kallsyms,
    parse_module_query_output,
    read_elf_section_bytes,
)
from .snapshot import Snapshot
from .state import ExecutionState


def _teardown_log(message: str) -> None:
    if not os.getenv("DYNAMIQ_DEBUG_TEARDOWN"):
        return
    try:
        with open("/tmp/dynamiq-teardown.log", "a", encoding="utf-8") as stream:
            stream.write(f"session pid={os.getpid()} {message}\n")
    except Exception:
        pass


@dataclass(slots=True)
class SessionConfig:
    backend_name: str = "qemu_user_instrumented"
    max_recent_events: int = 1024
    max_trace_entries: int = 4096
    max_memory_read: int = 256
    max_memory_search_matches: int = 1024
    max_disassembly_instructions: int = 64


@dataclass(slots=True)
class AnalysisSession:
    backend: BackendAdapter
    config: SessionConfig = field(default_factory=SessionConfig)
    state: ExecutionState = field(default_factory=ExecutionState)
    snapshots: dict[str, Snapshot] = field(default_factory=dict)
    annotations: dict[str, list[Annotation]] = field(default_factory=dict)
    breakpoints: list[int] = field(default_factory=list)
    breakpoint_conditions: dict[int, dict[str, Any]] = field(default_factory=dict)
    watchpoints: list[dict[str, Any]] = field(default_factory=list)
    _kernel_symbols: KernelSymbolCache = field(default_factory=KernelSymbolCache)

    def __post_init__(self) -> None:
        # Opt-in instrumentation is installed once at the shared backend boundary.
        # MCP and ScriptSession both construct AnalysisSession, so both API paths
        # emit the same primitive events without extra engine calls.
        if os.environ.get("DYNAMIQ_API_LOG"):
            from .instrumentation.recording import from_environment

            self.backend = from_environment(self.backend)

    def start(
        self,
        target: str,
        args: list[str] | None = None,
        cwd: str | None = None,
        qemu_config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self.state.session_status not in {"not_started", "closed"}:
            raise InvalidStateError("session already started")
        call_args = list(args or [])
        self.backend.start(target=target, args=call_args, cwd=cwd, qemu_config=qemu_config)
        self.state.session_status = "idle"
        self.state.backend = self.config.backend_name
        self.state.target = target
        self.state.args = call_args
        self.state.cwd = cwd
        self.state.trace_active = False
        self.state.trace_kind = None
        self.state.trace_file = None
        self.state.trace_event_types = []
        self.state.trace_address_ranges = []
        self.state.trace_start_head = 0
        self.state.capabilities = self.backend.capabilities()
        self._merge_state(self.backend.get_state())
        self._kernel_symbols = KernelSymbolCache()
        if self._is_system_mode() or (isinstance(qemu_config, dict) and qemu_config.get("mode") == "system"):
            self._configure_kernel_symbols(qemu_config=qemu_config, cwd=cwd)
        return self._response("start", {"target": target})

    def _is_system_mode(self) -> bool:
        return self.state.qemu_mode == "system"

    def _qemu_binary_path(self) -> str:
        return (
            self.state.launched_qemu_path
            or self.state.launched_qemu_user_path
            or self.state.launched_qemu_system_path
            or ""
        ).lower()

    def _configure_kernel_symbols(
        self,
        *,
        qemu_config: dict[str, Any] | None,
        cwd: str | None,
    ) -> None:
        cfg = dict(qemu_config or {})
        raw_args = cfg.get("qemu_args") or cfg.get("system_args") or []
        discovered = discover_kernel_files([str(item) for item in raw_args], cwd=cwd)
        cache = self._kernel_symbols
        cache.kernel_path = discovered.get("kernel")
        vmlinux = cfg.get("vmlinux")
        if isinstance(vmlinux, str) and vmlinux.strip():
            cache.vmlinux_path = vmlinux.strip()
        elif discovered.get("vmlinux"):
            cache.vmlinux_path = discovered["vmlinux"]
        system_map = cfg.get("system_map")
        if isinstance(system_map, str) and system_map.strip():
            cache.system_map_path = system_map.strip()
        elif discovered.get("system_map"):
            cache.system_map_path = discovered["system_map"]
        modules_cfg = cfg.get("modules")
        if isinstance(modules_cfg, dict):
            for mod_name, mod_path in modules_cfg.items():
                if isinstance(mod_path, str) and mod_path.strip():
                    cache.register_module_path(mod_path.strip(), name=str(mod_name))
        elif isinstance(modules_cfg, (list, tuple)):
            for mod_path in modules_cfg:
                if isinstance(mod_path, str) and mod_path.strip():
                    cache.register_module_path(mod_path.strip())

    def guest_exec(self, command: str, timeout: float = 10.0) -> dict[str, Any]:
        """Run a shell command on the guest serial console in system mode and return its output."""
        if not self._is_system_mode():
            raise UnsupportedOperationError("guest_exec is only available in system mode")
        if not isinstance(command, str) or not command.strip():
            raise InvalidStateError("guest_exec command must be non-empty")
        if self.state.stop_reason in {"breakpoint", "watchpoint"}:
            raise InvalidStateError(
                f"cannot run guest_exec while paused at a {self.state.stop_reason}; "
                "resolve modules/symbols at the shell prompt or pass vmlinux/modules to start_system"
            )
        token = secrets.token_hex(4)
        begin_marker = f"__DQ_{token}_B__"
        end_marker = f"__DQ_{token}_E__"
        # Splitting the echoed literal with "" prevents the tty echo from matching the markers.
        wire = f'echo __DQ_""{token}_B__; {command}; echo __DQ_""{token}_E__\n'
        cursor = self._stream_cursor("stdout")
        self.write_stdin(wire, symbolic=False)
        adv = self.advance(mode="continue", timeout=timeout, wait_for=end_marker, stdout_cursor=cursor)
        res = adv.get("result") or {}
        if not res.get("matched"):
            reason = res.get("stop_reason", "timeout")
            raise InvalidStateError(
                f"guest_exec did not complete (stop_reason={reason}); "
                "ensure the guest is at a serial shell prompt"
            )
        raw_out = str(res.get("stdout") or "").replace("\r", "")
        b_idx = raw_out.find(begin_marker)
        e_idx = raw_out.find(end_marker, b_idx + len(begin_marker) if b_idx >= 0 else 0)
        if b_idx >= 0 and e_idx >= 0:
            body = raw_out[b_idx + len(begin_marker) : e_idx]
        elif e_idx >= 0:
            body = raw_out[:e_idx]
        else:
            body = raw_out
        if body.startswith("\n"):
            body = body[1:]
        if body.endswith("\n"):
            body = body[:-1]
        return self._response(
            "guest_exec",
            {
                "command": command,
                "output": body,
                "cursor": res.get("cursor", cursor),
            },
        )

    def _ensure_kernel_modules(
        self,
        *,
        refresh: bool = False,
        allow_guest_query: bool = True,
    ) -> dict[str, dict[str, Any]]:
        cache = self._kernel_symbols
        if cache.modules_queried and not refresh:
            return cache.modules
        if not allow_guest_query or self.state.stop_reason in {"breakpoint", "watchpoint"}:
            return cache.modules
        out = self.guest_exec(build_module_query_command(), timeout=10.0)["result"]["output"]
        parsed = parse_module_query_output(out)
        for mod_name, info in parsed.items():
            host_path = cache.module_paths.get(mod_name)
            if host_path:
                info["path"] = host_path
                if int(info.get("load_base") or 0) == 0:
                    probed = self._probe_module_text_base(host_path)
                    if probed is not None:
                        info["load_base"] = probed
                        info.setdefault("sections", {})[".text"] = probed
        cache.modules = parsed
        cache.modules_queried = True
        cache.ko_symbols_cache.clear()
        return cache.modules

    def _probe_module_text_base(self, host_path: str) -> int | None:
        """Passively locate a kernel module's live .text base when kptr_restrict masks /proc/modules."""
        text_bytes = read_elf_section_bytes(host_path, ".text", max_bytes=64)
        if not text_bytes or len(text_bytes) < 6:
            return None
        sig_off = 0
        sig_len = min(8, len(text_bytes))
        for off in range(0, max(1, len(text_bytes) - 7)):
            chunk = text_bytes[off : off + 8]
            if b"\x00\x00\x00\x00" not in chunk:
                sig_off = off
                sig_len = 8
                break
        sig = text_bytes[sig_off : sig_off + sig_len]
        is_aarch64 = "aarch64" in self._qemu_binary_path()
        bases = (0xFFFF800000000000,) if is_aarch64 else (0xFFFFFFFFC0000000, 0xFFFFFFFFA0000000)
        for base in bases:
            for page in range(64):
                cand = base + page * 0x1000
                try:
                    raw_hex = self.read_memory(hex(cand + sig_off), sig_len)["result"].get("bytes", "")
                    if isinstance(raw_hex, str) and bytes.fromhex(raw_hex[: sig_len * 2]) == sig:
                        return cand
                except Exception:  # noqa: BLE001
                    continue
        return None

    def _ensure_kaslr_slide(self) -> int:
        cache = self._kernel_symbols
        if cache.kaslr_checked:
            return cache.kaslr_slide
        if not cache.vmlinux_path and not cache.system_map_path:
            cache.kaslr_checked = True
            return 0
        if self.state.stop_reason in {"breakpoint", "watchpoint"}:
            return cache.kaslr_slide
        host_syms = cache.load_host_kernel_symbols()
        host_anchors = {
            item["name"]: int(item["value"], 16)
            for item in host_syms
            if item.get("name") in {"_text", "_stext"} and isinstance(item.get("value"), str)
        }
        if not host_anchors:
            cache.kaslr_checked = True
            return 0
        try:
            out = self.guest_exec(
                "echo 0 >/proc/sys/kernel/kptr_restrict 2>/dev/null; "
                "grep -E ' [Tt] (_text|_stext)$' /proc/kallsyms 2>/dev/null | head -n 4",
                timeout=5.0,
            )["result"]["output"]
            live_syms = parse_kallsyms(out)
            for item in live_syms:
                name = item.get("name")
                if name in host_anchors and isinstance(item.get("loaded_address"), str):
                    slide = int(item["loaded_address"], 16) - host_anchors[name]
                    if slide != cache.kaslr_slide:
                        cache.kaslr_slide = slide
                        cache.kernel_symbols = None  # reload with new slide
                    break
        except Exception:
            pass
        cache.kaslr_checked = True
        return cache.kaslr_slide

    def _query_guest_kallsyms(
        self,
        *,
        name_filter: str | None = None,
        module_filter: str | None = None,
        max_count: int = 500,
    ) -> list[dict[str, Any]]:
        cache = self._kernel_symbols
        if self.state.stop_reason in {"breakpoint", "watchpoint"}:
            return [
                item
                for item in cache.kallsyms_cache
                if (not name_filter or name_filter.lower() in str(item.get("name", "")).lower())
                and (
                    not module_filter
                    or normalize_module_name(module_filter).lower() in str(item.get("module", "")).lower()
                )
            ][:max_count]

        prefix = "echo 0 >/proc/sys/kernel/kptr_restrict 2>/dev/null; "
        limit = max(max_count * 2, 500) if (name_filter and module_filter) else max_count
        if module_filter:
            mod_tag = f"[{normalize_module_name(module_filter)}]"
            cmd = f"{prefix}grep -F -- {shlex.quote(mod_tag)} /proc/kallsyms 2>/dev/null"
            if name_filter:
                cmd += f" | grep -i -F -- {shlex.quote(name_filter)}"
            cmd += f" | head -n {limit}"
        elif name_filter:
            cmd = f"{prefix}grep -i -F -- {shlex.quote(name_filter)} /proc/kallsyms 2>/dev/null | head -n {limit}"
        else:
            cmd = f"{prefix}head -n {limit} /proc/kallsyms 2>/dev/null"
        out = self.guest_exec(cmd, timeout=15.0)["result"]["output"]
        entries = parse_kallsyms(
            out,
            name_filter=name_filter,
            module_filter=module_filter,
            max_count=max_count,
        )
        cache.merge_kallsyms(entries)
        return entries

    def _system_symbols(
        self,
        *,
        max_count: int,
        name_filter: str | None,
        module_filter: str | None,
        include_modules: bool,
    ) -> dict[str, Any]:
        cache = self._kernel_symbols
        modules: dict[str, dict[str, Any]] = dict(cache.modules)
        needle = name_filter.lower() if isinstance(name_filter, str) and name_filter else None
        mod_needle = normalize_module_name(module_filter).lower() if isinstance(module_filter, str) and module_filter else None

        collected: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        def _append(items: list[dict[str, Any]]) -> None:
            for item in items:
                if len(collected) >= max_count:
                    break
                name = str(item.get("name", ""))
                if needle and needle not in name.lower():
                    continue
                if mod_needle and mod_needle not in str(item.get("module", "")).lower():
                    continue
                key = (name, str(item.get("loaded_address", "")))
                if key in seen:
                    continue
                seen.add(key)
                collected.append(item)

        if module_filter:
            modules = self._ensure_kernel_modules()
            for mod_name in modules:
                if mod_needle and mod_needle not in mod_name.lower():
                    continue
                _append(cache.load_host_module_symbols(mod_name))
            if len(collected) < max_count:
                _append(
                    self._query_guest_kallsyms(
                        name_filter=name_filter,
                        module_filter=module_filter,
                        max_count=max_count - len(collected),
                    )
                )
        else:
            if include_modules:
                modules = self._ensure_kernel_modules()
                for mod_name in modules:
                    _append(cache.load_host_module_symbols(mod_name))
            self._ensure_kaslr_slide()
            host_kernel = cache.load_host_kernel_symbols()
            if host_kernel:
                _append(host_kernel)
            if len(collected) < max_count and (not host_kernel or include_modules or (name_filter and not collected)):
                _append(
                    self._query_guest_kallsyms(
                        name_filter=name_filter,
                        module_filter=None,
                        max_count=max_count - len(collected),
                    )
                )

        return self._response(
            "symbols",
            {
                "target": cache.vmlinux_path or cache.system_map_path or "kernel",
                "elf_type": "KERNEL",
                "load_base": hex(cache.kaslr_slide),
                "include_modules": include_modules,
                "module_filter": module_filter,
                "modules": {
                    name: {
                        "load_base": hex(int(info["load_base"])),
                        "size": int(info.get("size", 0)),
                        "sections": {k: hex(v) for k, v in dict(info.get("sections") or {}).items()},
                    }
                    for name, info in modules.items()
                },
                "symbols": collected[:max_count],
            },
        )


    def pause(self, timeout: float = 5.0) -> dict[str, Any]:
        if self.state.session_status in {"not_started", "closed"}:
            raise InvalidStateError("session is not started")
        if self.state.session_status in {"idle", "paused"}:
            self.state.session_status = "paused"
            return self._response("pause", {"status": "paused", "noop": True})
        return self._forward("pause", self.backend.pause(timeout))

    def resume(self, timeout: float = 5.0) -> dict[str, Any]:
        return self._forward("resume", self.backend.resume(timeout))

    def run_until_address(self, address: str, timeout: float = 5.0) -> dict[str, Any]:
        return self._forward("run_until_address", self.backend.run_until_address(address, timeout))

    def step(self, count: int = 1, timeout: float = 5.0) -> dict[str, Any]:
        return self._forward("step", self.backend.step(count, timeout))

    def advance_basic_blocks(self, count: int = 1, timeout: float = 5.0) -> dict[str, Any]:
        return self._forward("advance_basic_blocks", self.backend.advance_basic_blocks(count, timeout))

    def advance(
        self,
        mode: str,
        count: int | None = None,
        timeout: float = 5.0,
        *,
        wait_for: str | None = None,
        stdout_cursor: int = 0,
    ) -> dict[str, Any]:
        normalized_mode = str(mode).strip().lower()
        if normalized_mode not in {"continue", "insn", "bb", "return"}:
            raise InvalidStateError("advance mode must be one of: continue, insn, bb, return")
        if normalized_mode in {"insn", "bb"}:
            if count is None:
                count = 1
            if count < 1:
                raise InvalidStateError("advance count must be >= 1")
        elif count is not None:
            raise InvalidStateError("advance count is only valid for insn and bb modes")
        if wait_for is not None:
            if normalized_mode != "continue":
                raise InvalidStateError("wait_for is only supported with mode='continue'")
            if not isinstance(wait_for, str) or wait_for == "":
                raise InvalidStateError("wait_for must be a non-empty string")
            return self._advance_continue_wait_for(
                timeout=timeout,
                wait_for=wait_for,
                stdout_cursor=stdout_cursor,
            )

        if normalized_mode == "continue":
            return self._advance_continue(timeout)
        if normalized_mode == "insn":
            return self._advance_counted(mode="insn", count=int(count), timeout=timeout)
        if normalized_mode == "bb":
            return self._advance_counted(mode="bb", count=int(count), timeout=timeout)
        return self._advance_return(timeout)


    def bp_add(
        self,
        address: str | None = None,
        *,
        module: str | None = None,
        offset: int | str | None = None,
        symbol: str | None = None,
        root: int | str | None = None,
        privilege: int | None = None,
    ) -> dict[str, Any]:
        value, resolved = self._resolve_breakpoint_address(
            address=address,
            module=module,
            offset=offset,
            symbol=symbol,
        )
        previous = list(self.breakpoints)
        previous_conditions = dict(self.breakpoint_conditions)
        if value not in self.breakpoints:
            self.breakpoints.append(value)
        condition: dict[str, Any] = {}
        if root is not None:
            condition["root"] = hex(self._parse_address(root))
        if privilege is not None:
            if isinstance(privilege, bool) or not isinstance(privilege, int) or privilege < 0:
                raise InvalidStateError("privilege must be a non-negative integer (CPL/EL)")
            condition["privilege"] = privilege
        if condition:
            self.breakpoint_conditions[value] = condition
        else:
            self.breakpoint_conditions.pop(value, None)
        try:
            armed = self._sync_backend_breakpoints()
        except Exception:
            self.breakpoints[:] = previous
            self.breakpoint_conditions = previous_conditions
            raise
        result: dict[str, Any] = {
            "address": hex(value),
            "breakpoints": [hex(item) for item in self.breakpoints],
            "armed": armed,
        }
        if condition:
            result["condition"] = condition
        if resolved:
            result["resolved"] = resolved
        return self._response("bp_add", result)

    def bp_del(self, address: str) -> dict[str, Any]:
        normalized = str(address).strip()
        if normalized == "":
            raise InvalidStateError("breakpoint address must be non-empty")
        value = self._parse_address(normalized)
        previous = list(self.breakpoints)
        if value in self.breakpoints:
            self.breakpoints.remove(value)
        try:
            armed = self._sync_backend_breakpoints()
        except Exception:
            self.breakpoints[:] = previous
            raise
        return self._response(
            "bp_del",
            {
                "address": hex(value),
                "breakpoints": [hex(item) for item in self.breakpoints],
                "armed": armed,
            },
        )

    def bp_clear(self) -> dict[str, Any]:
        previous = list(self.breakpoints)
        self.breakpoints.clear()
        try:
            armed = self._sync_backend_breakpoints()
        except Exception:
            self.breakpoints[:] = previous
            raise
        return self._response("bp_clear", {"breakpoints": [], "armed": armed})

    def bp_list(self) -> dict[str, Any]:
        return self._response("bp_list", {"breakpoints": [hex(item) for item in self.breakpoints]})

    def bp_run(self, timeout: float = 5.0, max_steps: int = 10000) -> dict[str, Any]:
        if not self.breakpoints:
            raise InvalidStateError("no breakpoints configured")
        # GDB continue semantics: if already paused on a breakpoint, step 1
        # instruction past it before continuing so we do not immediately re-trap
        # on the exact same PC forever.
        current_pc = self._parse_optional_address(self.state.pc)
        if current_pc is not None and current_pc in self.breakpoints:
            step_resp = self.step(1, timeout=timeout)
            new_pc = self._parse_optional_address(
                step_resp.get("result", {}).get("pc") or self.state.pc
            )
            if new_pc is not None and new_pc != current_pc and new_pc in self.breakpoints:
                return self._response(
                    "bp_run",
                    {
                        "matched": True,
                        "matched_address": hex(new_pc),
                        "breakpoints": [hex(item) for item in self.breakpoints],
                    },
                )
        result = self.break_at_addresses([hex(item) for item in self.breakpoints], timeout=timeout, max_steps=max_steps)
        return self._response("bp_run", dict(result.get("result", {})))

    def _sync_backend_breakpoints(self) -> bool:
        backend_method = getattr(self.backend, "set_breakpoints", None)
        if not callable(backend_method):
            return False
        for stale in [a for a in self.breakpoint_conditions if a not in self.breakpoints]:
            del self.breakpoint_conditions[stale]
        try:
            if self.breakpoint_conditions:
                result = backend_method(
                    [hex(item) for item in self.breakpoints],
                    conditions={hex(a): c for a, c in self.breakpoint_conditions.items()},
                )
            else:
                result = backend_method([hex(item) for item in self.breakpoints])
        except UnsupportedOperationError:
            return False
        if not isinstance(result, dict):
            return False
        self._merge_state(result.get("state") or {})
        return True

    def watch(self, address: int | str, size: int, mode: str = "write") -> dict[str, Any]:
        value = self._parse_address(address)
        normalized_mode = str(mode).strip().lower()
        if normalized_mode != "write" and normalized_mode != "read":
            raise InvalidStateError("only read/write watchpoints are supported")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise InvalidStateError("watchpoint size must be a positive integer")
        entry = {"address": hex(value), "size": size, "mode": normalized_mode}
        self.watchpoints = [
            item
            for item in self.watchpoints
            if not (
                item.get("address") == entry["address"]
                and item.get("size") == size
                and item.get("mode") == normalized_mode
            )
        ]
        self.watchpoints.append(entry)
        armed = self._sync_backend_watchpoints()
        return self._response(
            "watch",
            {
                "watchpoint": dict(entry),
                "watchpoints": [dict(item) for item in self.watchpoints],
                "armed": armed,
            },
        )

    def watch_clear(self) -> dict[str, Any]:
        self.watchpoints.clear()
        armed = self._sync_backend_watchpoints()
        return self._response("watch_clear", {"watchpoints": [], "armed": armed})

    def _sync_backend_watchpoints(self) -> bool:
        backend_method = getattr(self.backend, "set_watchpoints", None)
        if not callable(backend_method):
            return False
        try:
            result = backend_method([dict(item) for item in self.watchpoints])
        except UnsupportedOperationError:
            return False
        if not isinstance(result, dict):
            return False
        self._merge_state(result.get("state") or {})
        return True

    def break_at_addresses(
        self,
        addresses: list[str],
        timeout: float = 5.0,
        max_steps: int = 10000,
    ) -> dict[str, Any]:
        if not addresses:
            raise InvalidStateError("at least one address is required")
        if max_steps < 0:
            raise InvalidStateError("max_steps must be >= 0")
        targets = sorted({self._parse_address(item) for item in addresses})
        backend_break = getattr(self.backend, "break_at_addresses", None)
        if callable(backend_break):
            try:
                response = self._forward(
                    "break_at_addresses",
                    backend_break(
                        [hex(item) for item in targets],
                        timeout=timeout,
                        max_steps=max_steps,
                    ),
                )
                payload = response.get("result", {})
                matched = payload.get("matched")
                matched_address = self._parse_optional_address(payload.get("matched_address"))
                if matched is False or matched_address not in targets:
                    raise InvalidStateError("process stopped before hitting any requested breakpoint")
                return response
            except UnsupportedOperationError:
                pass

        current_pc = self._read_live_pc()
        steps = 0

        if current_pc is not None and current_pc in targets:
            # Continue semantics: do not immediately re-hit the current stop address.
            if max_steps == 0:
                raise InvalidStateError("max_steps exceeded before hitting any requested address")
            step_result = self.step(1, timeout=timeout)
            steps += 1
            current_pc = self._parse_optional_address(step_result.get("result", {}).get("pc"))
            if current_pc is None:
                current_pc = self._read_live_pc()

        while steps <= max_steps:
            if current_pc is not None and current_pc in targets:
                matched = hex(current_pc)
                return self._response(
                    "break_at_addresses",
                    {
                        "matched_address": matched,
                        "breakpoints": [hex(item) for item in targets],
                        "steps": steps,
                    },
                )
            if steps == max_steps:
                break
            step_result = self.step(1, timeout=timeout)
            steps += 1
            current_pc = self._parse_optional_address(step_result.get("result", {}).get("pc"))
            if current_pc is None:
                current_pc = self._read_live_pc()

        raise InvalidStateError("max_steps exceeded before hitting any requested address")

    def _advance_continue(self, timeout: float) -> dict[str, Any]:
        if self.breakpoints:
            result = self.bp_run(timeout=timeout)
            payload = dict(result.get("result", {}))
            matched_address = self._parse_optional_address(payload.get("matched_address"))
            if matched_address in self.breakpoints:
                stop_reason = "breakpoint"
            else:
                stop_reason = self._infer_stop_reason(payload, self._payload_pc(payload), completed=False)
            payload.update({"mode": "continue", "completed": False, "stop_reason": stop_reason})
            return self._response("advance", payload)

        self._forward("advance", self.backend.resume(timeout))
        deadline = time.time() + timeout
        while time.time() < deadline:
            state_payload = self.backend.get_state()
            self._merge_state(state_payload)

            if self.state.session_status in {"paused", "idle", "blocked", "exited", "closed"}:
                current_pc = self._parse_optional_address(self.state.pc)
                stop_reason = self._infer_stop_reason(state_payload, current_pc, completed=False)
                result = {
                    "mode": "continue",
                    "completed": False,
                    "stop_reason": stop_reason,
                }
                if self._is_stdin_io_block():
                    result["stop_reason"] = "io"
                    result["stdout_ready"] = False
                    result["stderr_ready"] = False
                    self.state.session_status = "paused"
                    if isinstance(self.state.pc, str):
                        result["pc"] = self.state.pc
                    return self._response("advance", result)
                if self.state.session_status == "blocked":
                    if isinstance(self.state.syscall, str):
                        result["syscall"] = self.state.syscall
                    if isinstance(self.state.syscall_number, int):
                        result["syscall_number"] = self.state.syscall_number
                    if isinstance(self.state.syscall_fd, int):
                        result["syscall_fd"] = self.state.syscall_fd
                if stop_reason == "paused" and self.state.session_status in {"paused", "idle"}:
                    if self.state.pending_termination:
                        result["stop_reason"] = "termination_pending"
                        if isinstance(self.state.termination_kind, str):
                            result["termination_kind"] = self.state.termination_kind
                    else:
                        result["stop_reason"] = "io"
                        result["stdout_ready"] = False
                        result["stderr_ready"] = False
                if isinstance(self.state.pc, str):
                    result["pc"] = self.state.pc
                return self._response("advance", result)
            time.sleep(0.05)
        self._merge_state(self.backend.get_state())
        result = {
            "mode": "continue",
            "completed": False,
            "timed_out": True,
            "stop_reason": "running" if self.state.session_status == "running" else "unknown",
        }
        if isinstance(self.state.pc, str):
            result["pc"] = self.state.pc
        return self._response("advance", result)

    def _drain_stdout_from(self, cursor: int) -> tuple[str, int]:
        parts: list[str] = []
        cur = max(0, int(cursor))
        for _ in range(64):
            resp = self.read_stdout(cursor=cur, max_chars=16384)
            payload = resp.get("result") if isinstance(resp, dict) else None
            if not isinstance(payload, dict):
                break
            chunk = payload.get("data")
            next_cur = payload.get("cursor")
            if isinstance(chunk, str) and chunk:
                parts.append(chunk)
            if isinstance(next_cur, int) and next_cur > cur:
                cur = next_cur
            else:
                break
            if not chunk:
                break
        return "".join(parts), cur

    @staticmethod
    def _clip_stdout_tail(text: str, max_chars: int = 16384) -> tuple[str, bool]:
        if len(text) <= max_chars:
            return text, False
        return text[-max_chars:], True

    def _advance_continue_wait_for(
        self,
        timeout: float,
        wait_for: str,
        stdout_cursor: int = 0,
    ) -> dict[str, Any]:
        cur = max(0, int(stdout_cursor))
        captured, cur = self._drain_stdout_from(cur)

        def _make_result(
            *,
            matched: bool,
            stop_reason: str,
            timed_out: bool = False,
        ) -> dict[str, Any]:
            clipped, truncated = self._clip_stdout_tail(captured)
            res: dict[str, Any] = {
                "mode": "continue",
                "completed": matched,
                "matched": matched,
                "wait_for": wait_for,
                "stop_reason": stop_reason,
                "stdout": clipped,
                "cursor": cur,
            }
            if truncated:
                res["stdout_truncated"] = True
            if timed_out:
                res["timed_out"] = True
            if isinstance(self.state.pc, str):
                res["pc"] = self.state.pc
            return self._response("advance", res)

        if wait_for in captured:
            if self.state.session_status == "running":
                try:
                    self.pause(timeout=min(5.0, max(1.0, timeout)))
                except Exception:
                    pass
                self._merge_state(self.backend.get_state())
            return _make_result(matched=True, stop_reason="stdout_match")

        if self.state.session_status != "running":
            self._forward("advance", self.backend.resume(timeout))

        deadline = time.time() + timeout
        while time.time() < deadline:
            chunk, cur = self._drain_stdout_from(cur)
            if chunk:
                captured += chunk
                if wait_for in captured:
                    try:
                        self.pause(timeout=5.0)
                    except Exception:
                        pass
                    self._merge_state(self.backend.get_state())
                    return _make_result(matched=True, stop_reason="stdout_match")

            state_payload = self.backend.get_state()
            self._merge_state(state_payload)
            if self.state.session_status in {"paused", "idle", "blocked", "exited", "closed"}:
                tail, cur = self._drain_stdout_from(cur)
                if tail:
                    captured += tail
                if wait_for in captured:
                    return _make_result(matched=True, stop_reason="stdout_match")
                current_pc = self._parse_optional_address(self.state.pc)
                stop_reason = self._infer_stop_reason(state_payload, current_pc, completed=False)
                if self._is_stdin_io_block():
                    stop_reason = "io"
                    self.state.session_status = "paused"
                elif stop_reason == "paused" and self.state.session_status in {"paused", "idle"} and self.state.pending_termination:
                    stop_reason = "termination_pending"
                return _make_result(matched=False, stop_reason=stop_reason)

            time.sleep(0.05)

        tail, cur = self._drain_stdout_from(cur)
        if tail:
            captured += tail
        if wait_for in captured:
            try:
                self.pause(timeout=5.0)
            except Exception:
                pass
            self._merge_state(self.backend.get_state())
            return _make_result(matched=True, stop_reason="stdout_match")

        if self.state.session_status == "running":
            try:
                self.pause(timeout=5.0)
            except Exception:
                pass
        self._merge_state(self.backend.get_state())
        return _make_result(matched=False, stop_reason="timeout", timed_out=True)

    def _wait_for_continue_stop(
        self,
        timeout: float,
        *,
        wait_past_initial_stdin_block: bool = False,
    ) -> dict[str, Any]:
        start_time = time.time()
        deadline = start_time + timeout
        # When write_stdin just unblocked a read(0) syscall, allow a brief grace
        # window for the guest thread to leave the previous syscall_block before
        # treating a blocked read(0) state as a fresh stop.
        unblock_grace_deadline = start_time + min(0.2, timeout * 0.25)
        left_initial_block = not wait_past_initial_stdin_block
        while time.time() < deadline:
            state_payload = self.backend.get_state()
            self._merge_state(state_payload)
            if not left_initial_block:
                if not self._is_stdin_io_block():
                    left_initial_block = True
                elif time.time() < unblock_grace_deadline:
                    time.sleep(0.01)
                    continue
                else:
                    left_initial_block = True
            if self.state.session_status in {"paused", "idle", "blocked", "exited", "closed"}:
                result = self._continue_stop_result(state_payload)
                return self._response("advance", result)
            time.sleep(0.02)
        self._merge_state(self.backend.get_state())
        result = {
            "mode": "continue",
            "completed": False,
            "timed_out": True,
            "stop_reason": "running" if self.state.session_status == "running" else "unknown",
        }
        if isinstance(self.state.pc, str):
            result["pc"] = self.state.pc
        return self._response("advance", result)

    def _continue_stop_result(self, state_payload: dict[str, Any]) -> dict[str, Any]:
        current_pc = self._parse_optional_address(self.state.pc)
        if current_pc is None and self.state.session_status in {"paused", "idle", "blocked"}:
            current_pc = self._read_live_pc()
        stop_reason = self._infer_stop_reason(state_payload, current_pc, completed=False)
        result: dict[str, Any] = {
            "mode": "continue",
            "completed": False,
            "stop_reason": stop_reason,
        }
        if self.state.session_status == "blocked":
            if self._is_stdin_io_block():
                self.state.session_status = "paused"
                result["stop_reason"] = "io"
                result["stdout_ready"] = False
                result["stderr_ready"] = False
                if isinstance(self.state.pc, str):
                    result["pc"] = self.state.pc
                return result
            if isinstance(self.state.syscall, str):
                result["syscall"] = self.state.syscall
            if isinstance(self.state.syscall_number, int):
                result["syscall_number"] = self.state.syscall_number
            if isinstance(self.state.syscall_fd, int):
                result["syscall_fd"] = self.state.syscall_fd
        if stop_reason == "paused" and self.state.session_status in {"paused", "idle"}:
            if self.state.pending_termination:
                result["stop_reason"] = "termination_pending"
                if isinstance(self.state.termination_kind, str):
                    result["termination_kind"] = self.state.termination_kind
            else:
                result["stop_reason"] = "io"
                result["stdout_ready"] = False
                result["stderr_ready"] = False
        if isinstance(self.state.pc, str):
            result["pc"] = self.state.pc
        return result

    def _advance_counted(self, mode: str, count: int, timeout: float) -> dict[str, Any]:
        current_pc = self._read_live_pc()
        executed = 0
        last_payload: dict[str, Any] = {}
        if current_pc is not None and current_pc in self.breakpoints:
            first_payload = self._advance_one_unit(mode, timeout)
            executed += 1
            current_pc = self._payload_pc(first_payload)
            last_payload = first_payload
            if current_pc is not None and current_pc in self.breakpoints:
                payload = self._format_advance_result(
                    mode=mode,
                    requested_count=count,
                    actual_count=executed,
                    completed=False,
                    stop_reason="breakpoint",
                    payload=first_payload,
                )
                return self._response("advance", payload)
            if self._payload_terminal(first_payload):
                payload = self._format_advance_result(
                    mode=mode,
                    requested_count=count,
                    actual_count=executed,
                    completed=False,
                    stop_reason=self._infer_stop_reason(first_payload, current_pc, completed=False),
                    payload=first_payload,
                )
                return self._response("advance", payload)
        while executed < count:
            step_payload = self._advance_one_unit(mode, timeout)
            executed += 1
            current_pc = self._payload_pc(step_payload)
            last_payload = step_payload
            if current_pc is not None and current_pc in self.breakpoints:
                payload = self._format_advance_result(
                    mode=mode,
                    requested_count=count,
                    actual_count=executed,
                    completed=False,
                    stop_reason="breakpoint",
                    payload=step_payload,
                )
                return self._response("advance", payload)
            if self._payload_terminal(step_payload):
                payload = self._format_advance_result(
                    mode=mode,
                    requested_count=count,
                    actual_count=executed,
                    completed=False,
                    stop_reason=self._infer_stop_reason(step_payload, current_pc, completed=False),
                    payload=step_payload,
                )
                return self._response("advance", payload)
        payload = self._format_advance_result(
            mode=mode,
            requested_count=count,
            actual_count=executed,
            completed=True,
            stop_reason="target_reached",
            payload=last_payload,
        )
        return self._response("advance", payload)

    def _advance_return(self, timeout: float) -> dict[str, Any]:
        return_address = self._current_return_address()
        if return_address is None:
            raise InvalidStateError("unable to determine return address for current frame")
        result = self.break_at_addresses([hex(return_address)], timeout=timeout, max_steps=10000)
        payload = dict(result.get("result", {}))
        payload.update(
            {
                "mode": "return",
                "return_address": hex(return_address),
                "completed": payload.get("matched_address") == hex(return_address),
                "stop_reason": "target_reached" if payload.get("matched_address") == hex(return_address) else "breakpoint",
            }
        )
        return self._response("advance", payload)

    def _advance_one_unit(self, mode: str, timeout: float) -> dict[str, Any]:
        if mode == "insn":
            return self._forward("advance", self.backend.step(1, timeout)).get("result", {})
        if mode == "bb":
            return self._forward("advance", self.backend.advance_basic_blocks(1, timeout)).get("result", {})
        raise InvalidStateError(f"unsupported advance mode: {mode}")

    def _format_advance_result(
        self,
        *,
        mode: str,
        requested_count: int,
        actual_count: int,
        completed: bool,
        stop_reason: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        result = dict(payload)
        result["mode"] = mode
        result["completed"] = completed
        result["stop_reason"] = stop_reason
        result["requested_count"] = requested_count
        result["actual_count"] = actual_count
        return result

    def _payload_pc(self, payload: dict[str, Any]) -> int | None:
        if not isinstance(payload, dict):
            return self._read_live_pc()
        for key in ("matched_pc", "pc", "matched_address"):
            value = payload.get(key)
            parsed = self._parse_optional_address(value)
            if parsed is not None:
                return parsed
        return self._read_live_pc()

    def _payload_terminal(self, payload: dict[str, Any]) -> bool:
        status = payload.get("status") if isinstance(payload, dict) else None
        if status == "exited":
            return True
        return self.state.session_status == "exited"

    def _infer_stop_reason(self, payload: dict[str, Any], current_pc: int | None, completed: bool) -> str:
        if current_pc is not None and current_pc in self.breakpoints:
            return "breakpoint"
        if isinstance(payload, dict):
            for key in ("stop_reason", "reason"):
                value = payload.get(key)
                if isinstance(value, str) and value:
                    return value
            status = payload.get("status")
            if status == "exited":
                return "exited"
        if self.state.session_status == "exited":
            return "exited"
        if isinstance(self.state.stop_reason, str) and self.state.stop_reason:
            return self.state.stop_reason
        if completed:
            return "target_reached"
        return "paused"

    def _is_stdin_io_block(self) -> bool:
        return (
            self.state.session_status == "blocked"
            and self.state.stop_reason == "syscall_block"
            and self.state.syscall == "read"
            and self.state.syscall_fd == 0
        )

    def _stream_cursor(self, stream_name: str) -> int:
        backend_method = getattr(self.backend, f"read_{stream_name}", None)
        if not callable(backend_method):
            return 0
        try:
            payload = backend_method(cursor=0, max_chars=1 << 20)
        except Exception:
            return 0
        result = payload.get("result", {}) if isinstance(payload, dict) else {}
        cursor = result.get("cursor")
        return int(cursor) if isinstance(cursor, int) and cursor >= 0 else 0

    def _read_live_pc(self) -> int | None:
        live_pc: int | None = None
        try:
            registers = self.get_registers(["rip", "eip", "pc"])["result"].get("registers", {})
        except Exception:
            registers = {}
        for key in ("rip", "eip", "pc"):
            value = registers.get(key)
            parsed = self._parse_optional_address(value)
            if parsed is not None:
                live_pc = parsed
                break
        if live_pc is None:
            live_pc = self._parse_optional_address(self.state.pc)
        return live_pc

    def _current_pointer_size(self) -> int:
        regs64 = self.get_registers(["pc", "rip", "rbp", "rsp"]).get("result", {}).get("registers", {})
        regs32 = self.get_registers(["pc", "eip", "ebp", "esp"]).get("result", {}).get("registers", {})
        pc64 = self._parse_optional_address(regs64.get("pc") or regs64.get("rip"))
        pc32 = self._parse_optional_address(regs32.get("pc") or regs32.get("eip"))
        qemu_path = self._qemu_binary_path()
        if "aarch64" in qemu_path:
            return 8
        if "i386" in qemu_path:
            return 4
        if "x86_64" in qemu_path:
            return 8
        return 8 if pc64 is not None and (pc32 is None or pc64 > 0xFFFFFFFF) else 4

    def _current_return_address(self) -> int | None:
        qemu_path = self._qemu_binary_path()
        if "aarch64" in qemu_path:
            regs = self.get_registers(["x30"]).get("result", {}).get("registers", {})
            lr = self._parse_optional_address(regs.get("x30"))
            if lr is not None and lr != 0:
                return lr
        try:
            bt = self.backtrace(max_frames=2)
            frames = bt.get("result", {}).get("frames", [])
            if isinstance(frames, list) and len(frames) > 1:
                ret = self._parse_optional_address(frames[1].get("pc"))
                if ret is not None:
                    return ret
        except Exception:
            pass
        regs = self.get_registers(["x30", "rsp", "esp"]).get("result", {}).get("registers", {})
        lr = self._parse_optional_address(regs.get("x30"))
        if lr is not None and lr != 0:
            return lr
        sp = self._parse_optional_address(regs.get("rsp") or regs.get("esp"))
        if sp is None:
            return None
        pointer_size = self._current_pointer_size()
        return self._read_pointer(sp, pointer_size)

    def write_stdin(self, data: str | bytes, symbolic: bool = False) -> dict[str, Any]:
        return self._forward("write_stdin", self.backend.write_stdin(data, symbolic=symbolic))

    def write_stdin_and_advance(
        self,
        data: str | bytes,
        *,
        symbolic: bool = False,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        try:
            self._merge_state(self.backend.get_state())
        except Exception:
            pass
        should_observe_without_resume = self.state.session_status in {"blocked", "running"}
        was_stdin_blocked = self._is_stdin_io_block()
        if should_observe_without_resume:
            if self.breakpoints:
                self._sync_backend_breakpoints()
            if self.watchpoints:
                self._sync_backend_watchpoints()
        write_result = self.write_stdin(data=data, symbolic=symbolic)
        if should_observe_without_resume:
            advance_result = self._wait_for_continue_stop(
                timeout,
                wait_past_initial_stdin_block=was_stdin_blocked,
            )
        else:
            advance_result = self.advance(mode="continue", timeout=timeout)
        return self._response(
            "write_stdin_and_advance",
            {
                "write": dict(write_result.get("result") or {}),
                "advance": dict(advance_result.get("result") or {}),
            },
        )

    def close_stdin(self) -> dict[str, Any]:
        backend_method = getattr(self.backend, "close_stdin", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support closing stdin")
        return self._forward("close_stdin", backend_method())

    def read_stdout(self, cursor: int = 0, max_chars: int = 4096) -> dict[str, Any]:
        return self._forward("read_stdout", self.backend.read_stdout(cursor, max_chars))

    def read_stderr(self, cursor: int = 0, max_chars: int = 4096) -> dict[str, Any]:
        return self._forward("read_stderr", self.backend.read_stderr(cursor, max_chars))

    def symbols(
        self,
        max_count: int = 500,
        name_filter: str | None = None,
        module_filter: str | None = None,
        include_modules: bool = False,
    ) -> dict[str, Any]:
        if max_count < 1:
            raise InvalidStateError("max_count must be >= 1")
        if self._is_system_mode():
            return self._system_symbols(
                max_count=max_count,
                name_filter=name_filter,
                module_filter=module_filter,
                include_modules=include_modules,
            )
        target = self.state.target
        if not isinstance(target, str) or target == "":
            raise InvalidStateError("session target is not available")
        elf_type = self._read_elf_type(target)
        load_base = 0
        if elf_type == "DYN":
            maps_result = self.list_memory_maps()["result"]
            regions = maps_result.get("maps", {}).get("regions", [])
            candidates = self._resolve_pie_bases(target=target, regions=regions)
            if not candidates:
                raise InvalidStateError("unable to resolve PIE load base from memory maps")
            load_base = min(candidates)
        symbols = self._read_elf_symbols(target, elf_type=elf_type, load_base=load_base, max_count=max_count, name_filter=name_filter)
        if len(symbols) < max_count:
            symbols.extend(
                self._read_plt_symbols(
                    target,
                    elf_type=elf_type,
                    load_base=load_base,
                    max_count=max_count - len(symbols),
                    name_filter=name_filter,
                    existing_names={str(item.get("name")) for item in symbols},
                )
            )
        if len(symbols) < max_count and (include_modules or module_filter):
            symbols.extend(
                self._read_loaded_module_symbols(
                    regions=self.list_memory_maps()["result"].get("maps", {}).get("regions", []),
                    max_count=max_count - len(symbols),
                    name_filter=name_filter,
                    module_filter=module_filter,
                    exclude_paths={os.path.realpath(target)},
                )
            )
        return self._response(
            "symbols",
            {
                "target": target,
                "elf_type": elf_type,
                "load_base": hex(load_base),
                "include_modules": include_modules,
                "module_filter": module_filter,
                "symbols": symbols,
            },
        )

    def get_registers(self, names: list[str] | None = None) -> dict[str, Any]:
        return self._forward("get_registers", self.backend.get_registers(names))

    def backtrace(self, max_frames: int = 16) -> dict[str, Any]:
        if max_frames < 1:
            raise InvalidStateError("max_frames must be >= 1")
        regs64 = self.get_registers(["pc", "rip", "rbp", "rsp", "x29", "sp"]).get("result", {}).get("registers", {})
        regs32 = self.get_registers(["pc", "eip", "ebp", "esp"]).get("result", {}).get("registers", {})
        if not isinstance(regs64, dict) or not isinstance(regs32, dict):
            raise InvalidStateError("register read did not return a register map")

        pc64 = self._parse_optional_address(regs64.get("pc") or regs64.get("rip"))
        fp64 = self._parse_optional_address(regs64.get("rbp") or regs64.get("x29"))
        sp64 = self._parse_optional_address(regs64.get("rsp") or regs64.get("sp"))
        pc32 = self._parse_optional_address(regs32.get("pc") or regs32.get("eip"))
        fp32 = self._parse_optional_address(regs32.get("ebp"))
        sp32 = self._parse_optional_address(regs32.get("esp"))

        qemu_path = self._qemu_binary_path()
        if "aarch64" in qemu_path:
            prefer_64 = True
        elif "i386" in qemu_path:
            prefer_64 = False
        elif "x86_64" in qemu_path:
            prefer_64 = True
        else:
            prefer_64 = pc64 is not None and pc64 > 0xFFFFFFFF

        if prefer_64:
            pc = pc64 if pc64 is not None else pc32
            fp = fp64 if fp64 is not None else fp32
            sp = sp64 if sp64 is not None else sp32
            pointer_size = 8
        else:
            pc = pc32 if pc32 is not None else pc64
            fp = fp32 if fp32 is not None else fp64
            sp = sp32 if sp32 is not None else sp64
            pointer_size = 4

        if pc is None:
            pc = self._parse_optional_address(self.state.pc)
        if pc is None:
            raise InvalidStateError("unable to determine instruction pointer for backtrace")

        symbol_table = self._build_symbol_lookup()
        frames: list[dict[str, Any]] = []
        frames.append(self._format_bt_frame(index=0, pc=pc, sp=sp, fp=fp, symbol_table=symbol_table))

        reason: str | None = None
        current_fp = fp
        for index in range(1, max_frames):
            if current_fp is None or current_fp == 0:
                reason = "frame_pointer_unavailable"
                break
            next_fp = self._read_pointer(current_fp, pointer_size)
            ret_addr = self._read_pointer(current_fp + pointer_size, pointer_size)
            if ret_addr is None or ret_addr == 0:
                reason = "return_address_unavailable"
                break
            frame = self._format_bt_frame(index=index, pc=ret_addr, sp=None, fp=next_fp, symbol_table=symbol_table)
            frames.append(frame)
            if next_fp is None or next_fp <= current_fp:
                reason = "frame_chain_terminated"
                break
            current_fp = next_fp

        return self._response(
            "backtrace",
            {
                "frames": frames,
                "pointer_size": pointer_size,
                "reason": reason,
                "truncated": len(frames) >= max_frames,
            },
        )

    def read_memory(self, address: str, size: int, address_space: str | None = None) -> dict[str, Any]:
        if size > self.config.max_memory_read:
            raise InvalidStateError(f"memory read exceeds max of {self.config.max_memory_read} bytes")
        if address_space is None:
            return self._forward("read_memory", self.backend.read_memory(address, size))
        return self._forward("read_memory", self.backend.read_memory(address, size, address_space=address_space))

    def write_memory(
        self,
        address: str,
        data: str | bytes,
        address_space: str | None = None,
    ) -> dict[str, Any]:
        payload_len = len(data) if isinstance(data, bytes) else len(str(data).strip().removeprefix("0x").removeprefix("0X")) // 2
        if payload_len < 1 or payload_len > 4096:
            raise InvalidStateError("memory write must be between 1 and 4096 bytes")
        backend_method = getattr(self.backend, "write_memory", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support memory writes")
        if address_space is not None:
            return self._forward(
                "write_memory",
                backend_method(address=address, data=data, address_space=address_space),
            )
        return self._forward("write_memory", backend_method(address=address, data=data))

    def read_symbolic_memory(self, address: str, size: int) -> dict[str, Any]:
        if size > self.config.max_memory_read:
            raise InvalidStateError(f"symbolic memory read exceeds max of {self.config.max_memory_read} bytes")
        backend_method = getattr(self.backend, "read_symbolic_memory", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support symbolic memory reads")
        return self._forward(
            "read_symbolic_memory", backend_method(address=address, size=size)
        )

    def mem_search(
        self,
        pattern: bytes | str,
        start: int | str | None = None,
        end: int | str | None = None,
        *,
        max_matches: int | None = None,
        chunk_size: int | None = None,
    ) -> dict[str, Any]:
        needle = self._normalize_search_pattern(pattern)
        if not needle:
            raise InvalidStateError("memory search pattern must not be empty")
        effective_chunk_size = chunk_size or self.config.max_memory_read
        if effective_chunk_size < len(needle):
            effective_chunk_size = len(needle)
        if effective_chunk_size > self.config.max_memory_read:
            raise InvalidStateError(f"memory search chunk size exceeds max of {self.config.max_memory_read} bytes")
        effective_max_matches = max_matches if max_matches is not None else self.config.max_memory_search_matches
        if effective_max_matches < 1:
            raise InvalidStateError("max_matches must be >= 1")
        ranges = self._memory_search_ranges(start, end)
        matches: list[int] = []
        truncated = False
        for range_start, range_end in ranges:
            if range_end <= range_start:
                continue
            truncated = self._search_memory_range(
                needle=needle,
                start=range_start,
                end=range_end,
                chunk_size=effective_chunk_size,
                max_matches=effective_max_matches,
                matches=matches,
            )
            if truncated:
                break
        return self._response(
            "mem_search",
            {
                "pattern": needle.hex(),
                "matches": [hex(item) for item in matches],
                "count": len(matches),
                "truncated": truncated,
                "ranges_scanned": len(ranges),
            },
        )

    def symbolize_memory(self, address: str, size: int, name: str | None = None) -> dict[str, Any]:
        max_sym = max(self.config.max_memory_read, 4096)
        if size > max_sym:
            raise InvalidStateError(f"memory symbolization exceeds max of {max_sym} bytes")
        backend_method = getattr(self.backend, "symbolize_memory", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support memory symbolization")
        return self._forward("symbolize_memory", backend_method(address=address, size=size, name=name))

    def symbolize_register(self, register: str, name: str | None = None) -> dict[str, Any]:
        backend_method = getattr(self.backend, "symbolize_register", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support register symbolization")
        return self._forward("symbolize_register", backend_method(register=register, name=name))

    def get_symbolic_expression(self, label: str) -> dict[str, Any]:
        backend_method = getattr(self.backend, "get_symbolic_expression", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support symbolic expression lookup")
        return self._forward("get_symbolic_expression", backend_method(label=label))

    def recent_path_constraints(self, limit: int = 16) -> dict[str, Any]:
        backend_method = getattr(self.backend, "recent_path_constraints", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support recent path-constraint lookup")
        return self._forward("recent_path_constraints", backend_method(limit=limit))

    def get_indirect_edges(self) -> dict[str, Any]:
        backend_method = getattr(self.backend, "get_indirect_edges", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support indirect-edge lookup")
        return self._forward("get_indirect_edges", backend_method())

    def path_constraint_closure(self, label: str) -> dict[str, Any]:
        backend_method = getattr(self.backend, "path_constraint_closure", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support path-constraint closure lookup")
        return self._forward("path_constraint_closure", backend_method(label=label))

    def solve_path_constraint(self, label: str, negate: bool = True) -> dict[str, Any]:
        backend_method = getattr(self.backend, "solve_path_constraint", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support path-constraint solving")
        return self._forward("solve_path_constraint", backend_method(label=label, negate=negate))

    def get_path_constraint_smt2(self, label: str, negate: bool = True) -> dict[str, Any]:
        backend_method = getattr(self.backend, "get_path_constraint_smt2", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support SMT2 path-constraint export")
        return self._forward("get_path_constraint_smt2", backend_method(label=label, negate=negate))

    def get_path_constraint_evaluated(self, label: str, negate: bool = True) -> dict[str, Any]:
        backend_method = getattr(self.backend, "get_path_constraint_evaluated", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support evaluated path-constraint export")
        return self._forward("get_path_constraint_evaluated", backend_method(label=label, negate=negate))

    def begin_value_solver_capture(self) -> dict[str, Any]:
        backend_method = getattr(self.backend, "begin_value_solver_capture", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support native value-solver capture")
        return self._forward("begin_value_solver_capture", backend_method())

    def begin_value_query_capture(self) -> dict[str, Any]:
        backend_method = getattr(self.backend, "begin_value_query_capture", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support value-query capture")
        return self._forward("begin_value_query_capture", backend_method())

    def query_value_range(
        self, label: str, lo: int | str = 0, hi: int | str = 0,
        base: int | str = 0, relaxation: str = "auto",
    ) -> dict[str, Any]:
        backend_method = getattr(self.backend, "query_value_range", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support value-range queries")
        return self._forward(
            "query_value_range",
            backend_method(label=label, lo=lo, hi=hi, base=base, relaxation=relaxation),
        )

    def query_value_eq(
        self, label: str, target: int | str, relaxation: str = "auto",
    ) -> dict[str, Any]:
        backend_method = getattr(self.backend, "query_value_eq", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support value equality queries")
        return self._forward(
            "query_value_eq",
            backend_method(label=label, target=target, relaxation=relaxation),
        )

    def export_value_solver(self, label: str) -> dict[str, Any]:
        backend_method = getattr(self.backend, "export_value_solver", None)
        if not callable(backend_method):
            raise UnsupportedOperationError("backend does not support native value-solver export")
        return self._forward("export_value_solver", backend_method(label=label))

    def set_constraint_pc_filter(self, ranges: list[dict[str, str]]) -> dict[str, Any]:
        backend_method = getattr(self.backend, "set_constraint_pc_filter", None)
        if backend_method is None:
            raise UnsupportedOperationError("backend does not support constraint PC filtering")
        return self._forward("set_constraint_pc_filter", backend_method(ranges=ranges))

    def clear_constraint_pc_filter(self) -> dict[str, Any]:
        backend_method = getattr(self.backend, "clear_constraint_pc_filter", None)
        if backend_method is None:
            raise UnsupportedOperationError("backend does not support constraint PC filtering")
        return self._forward("clear_constraint_pc_filter", backend_method())

    def get_constraint_pc_filter(self) -> dict[str, Any]:
        backend_method = getattr(self.backend, "get_constraint_pc_filter", None)
        if backend_method is None:
            raise UnsupportedOperationError("backend does not support constraint PC filtering")
        return self._forward("get_constraint_pc_filter", backend_method())

    def disassemble(self, address: str, count: int = 16) -> dict[str, Any]:
        if count > self.config.max_disassembly_instructions:
            raise InvalidStateError(
                f"disassembly request exceeds max of {self.config.max_disassembly_instructions} instructions"
            )
        return self._forward("disassemble", self.backend.disassemble(address, count))

    def list_memory_maps(self) -> dict[str, Any]:
        if self._is_system_mode():
            modules = self._ensure_kernel_modules()
            regions: list[dict[str, Any]] = []
            for mod_name, info in sorted(modules.items()):
                start = int(info.get("load_base", 0))
                size = int(info.get("size", 0))
                regions.append(
                    {
                        "start": hex(start),
                        "end": hex(start + size) if size > 0 else hex(start),
                        "size": size,
                        "permissions": "rwxk",
                        "offset": "0x0",
                        "name": mod_name,
                        "path": info.get("path") or f"/sys/module/{mod_name}",
                        "sections": {k: hex(v) for k, v in dict(info.get("sections") or {}).items()},
                    }
                )
            self.state.memory_maps = regions
            return self._response("list_memory_maps", {"maps": {"regions": regions}})
        response = self._forward("list_memory_maps", self.backend.list_memory_maps())
        regions = response.get("result", {}).get("maps", {}).get("regions", [])
        if isinstance(regions, list):
            self.state.memory_maps = [dict(item) for item in regions if isinstance(item, dict)]
        return response

    @staticmethod
    def _normalize_search_pattern(pattern: bytes | str) -> bytes:
        if isinstance(pattern, bytes):
            return pattern
        if isinstance(pattern, str):
            try:
                return pattern.encode("latin-1")
            except UnicodeEncodeError as exc:
                raise InvalidStateError("memory search string pattern must contain only byte-sized characters") from exc
        raise InvalidStateError("memory search pattern must be bytes or string")

    def _memory_search_ranges(self, start: int | str | None, end: int | str | None) -> list[tuple[int, int]]:
        start_value = self._parse_address(start) if start is not None else None
        end_value = self._parse_address(end) if end is not None else None
        if (start_value is None) != (end_value is None):
            raise InvalidStateError("memory search requires both start and end or neither")
        if start_value is not None and end_value is not None:
            if end_value <= start_value:
                raise InvalidStateError("memory search end must be greater than start")

        try:
            maps = self.list_memory_maps()["result"].get("maps", {}).get("regions", [])
        except Exception:
            if start_value is not None and end_value is not None:
                return [(start_value, end_value)]
            raise
        ranges: list[tuple[int, int]] = []
        if not isinstance(maps, list):
            if start_value is not None and end_value is not None:
                return [(start_value, end_value)]
            return ranges
        for region in maps:
            if not isinstance(region, dict):
                continue
            perm = region.get("perm")
            if isinstance(perm, str) and not perm.startswith("r"):
                continue
            region_start = self._parse_optional_address(region.get("start"))
            region_end = self._parse_optional_address(region.get("end"))
            if region_start is None or region_end is None or region_end <= region_start:
                continue
            if start_value is not None and end_value is not None:
                region_start = max(region_start, start_value)
                region_end = min(region_end, end_value)
            if region_end > region_start:
                ranges.append((region_start, region_end))
        return ranges

    def _search_memory_range(
        self,
        *,
        needle: bytes,
        start: int,
        end: int,
        chunk_size: int,
        max_matches: int,
        matches: list[int],
    ) -> bool:
        overlap = max(len(needle) - 1, 0)
        carry = b""
        cursor = start
        while cursor < end:
            size = min(chunk_size, end - cursor)
            try:
                response = self.read_memory(hex(cursor), size)
            except Exception:
                carry = b""
                cursor += size
                continue
            hex_bytes = response.get("result", {}).get("bytes")
            if not isinstance(hex_bytes, str):
                carry = b""
                cursor += size
                continue
            try:
                data = bytes.fromhex(hex_bytes)
            except ValueError:
                carry = b""
                cursor += size
                continue
            combined = carry + data
            combined_base = cursor - len(carry)
            search_from = 0
            while True:
                found = combined.find(needle, search_from)
                if found < 0:
                    break
                address = combined_base + found
                if start <= address and address + len(needle) <= end and (not matches or matches[-1] != address):
                    matches.append(address)
                    if len(matches) >= max_matches:
                        return True
                search_from = found + 1
            carry = combined[-overlap:] if overlap else b""
            cursor += size
        return False

    def _resolve_breakpoint_address(
        self,
        *,
        address: str | None,
        module: str | None,
        offset: int | str | None,
        symbol: str | None,
    ) -> tuple[int, dict[str, Any]]:
        if address is not None:
            if module is not None or offset is not None or symbol is not None:
                raise InvalidStateError("address breakpoints cannot include module, offset, or symbol")
            normalized = str(address).strip()
            if normalized == "":
                raise InvalidStateError("breakpoint address must be non-empty")
            return self._parse_address(normalized), {}

        if offset is not None:
            if symbol is not None:
                raise InvalidStateError("module+offset breakpoints cannot include symbol")
            if module is None or str(module).strip() == "":
                raise InvalidStateError("breakpoint module must be non-empty")
            module_name = str(module).strip()
            resolved_module = self._resolve_module(module_name)
            offset_value = self._parse_address(offset)
            address_value = int(resolved_module["load_base"]) + offset_value
            return address_value, {
                "module": module_name,
                "module_path": resolved_module["path"],
                "module_base": hex(int(resolved_module["load_base"])),
                "offset": hex(offset_value),
            }

        if symbol is None:
            raise InvalidStateError("provide exactly one breakpoint target: address, module+offset, or symbol")
        symbol_name = str(symbol).strip()
        if symbol_name == "":
            raise InvalidStateError("breakpoint symbol must be non-empty")
        module_name = str(module).strip() if module is not None else None
        if module_name is not None and module_name == "":
            raise InvalidStateError("breakpoint module must be non-empty")
        address_value, resolved = self._resolve_symbol_breakpoint(symbol_name, module_name)
        return address_value, resolved

    def take_snapshot(self, name: str | None = None) -> dict[str, Any]:
        response = self._forward("take_snapshot", self.backend.take_snapshot(name))
        snapshot_result = response["result"]
        snapshot = Snapshot(
            snapshot_id=snapshot_result["snapshot_id"],
            name=snapshot_result.get("name"),
            created_at=float(snapshot_result["created_at"]),
            pc=snapshot_result.get("pc"),
            thread_id=snapshot_result.get("thread_id"),
            event_id=snapshot_result.get("event_id"),
            metadata=dict(snapshot_result.get("metadata") or {}),
        )
        self.snapshots[snapshot.snapshot_id] = snapshot
        self.state.last_snapshot_id = snapshot.snapshot_id
        return response

    def restore_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        self._kernel_symbols.clear_live()
        return self._forward("restore_snapshot", self.backend.restore_snapshot(snapshot_id))

    def diff_snapshots(self, left_id: str, right_id: str) -> dict[str, Any]:
        return self._forward("diff_snapshots", self.backend.diff_snapshots(left_id, right_id))

    def get_recent_events(
        self,
        limit: int = 100,
        event_types: list[str] | None = None,
    ) -> dict[str, Any]:
        return self._forward("get_recent_events", self.backend.get_recent_events(limit, event_types))

    def get_trace(self, limit: int = 100) -> dict[str, Any]:
        return self._forward("get_trace", self.backend.get_trace(limit))

    def trace_start(
        self,
        event_types: list[str] | None = None,
        address_ranges: list[tuple[str, str]] | None = None,
    ) -> dict[str, Any]:
        backend_trace_start = getattr(self.backend, "trace_start", None)
        if callable(backend_trace_start):
            response = self._forward(
                "trace_start",
                backend_trace_start(event_types=event_types, address_ranges=address_ranges),
            )
        else:
            response = self._forward(
                "trace_start",
                self.backend.configure_event_filters(event_types=event_types, address_ranges=address_ranges),
            )
        filters = response.get("result", {}).get("filters", {})
        trace_event_types = filters.get("event_types", []) if isinstance(filters, dict) else []
        trace_address_ranges = filters.get("address_ranges", []) if isinstance(filters, dict) else []
        result = response.get("result", {})
        self.state.trace_active = bool(result.get("trace_active", True))
        if isinstance(result.get("trace_kind"), str):
            self.state.trace_kind = result["trace_kind"]
        if isinstance(result.get("trace_file"), str):
            self.state.trace_file = result["trace_file"]
        self.state.trace_event_types = list(trace_event_types if isinstance(trace_event_types, list) else [])
        self.state.trace_address_ranges = list(trace_address_ranges if isinstance(trace_address_ranges, list) else [])
        self.state.trace_start_head = int(self.state.trace_head)
        return self._response(
            "trace_start",
            {
                "filters": filters,
                "trace_active": self.state.trace_active,
                "trace_kind": self.state.trace_kind,
                "trace_file": self.state.trace_file,
                "trace_start_head": self.state.trace_start_head,
            },
        )

    def trace_stop(self) -> dict[str, Any]:
        backend_trace_stop = getattr(self.backend, "trace_stop", None)
        if callable(backend_trace_stop):
            response = self._forward("trace_stop", backend_trace_stop())
            result = response.get("result", {})
            self.state.trace_active = bool(result.get("trace_active", False))
            if "trace_kind" in result:
                self.state.trace_kind = result.get("trace_kind")
            elif not self.state.trace_active:
                self.state.trace_kind = None
            if "trace_file" in result:
                self.state.trace_file = result.get("trace_file")
        else:
            self.state.trace_active = False
            self.state.trace_kind = None
        return self._response(
            "trace_stop",
            {
                "trace_active": self.state.trace_active,
                "trace_kind": self.state.trace_kind,
                "trace_file": self.state.trace_file,
                "trace_start_head": self.state.trace_start_head,
            },
        )

    def trace_status(self) -> dict[str, Any]:
        backend_trace_status = getattr(self.backend, "trace_status", None)
        if callable(backend_trace_status):
            response = self._forward("trace_status", backend_trace_status())
            result = response.get("result", {})
            if "trace_active" in result:
                self.state.trace_active = bool(result.get("trace_active"))
            if "trace_kind" in result:
                self.state.trace_kind = result.get("trace_kind")
            if "trace_file" in result:
                self.state.trace_file = result.get("trace_file")
        return self._response(
            "trace_status",
            {
                "trace_active": self.state.trace_active,
                "trace_kind": self.state.trace_kind,
                "trace_file": self.state.trace_file,
                "trace_event_types": list(self.state.trace_event_types),
                "trace_address_ranges": list(self.state.trace_address_ranges),
                "trace_start_head": self.state.trace_start_head,
                "trace_head": self.state.trace_head,
            },
        )

    def trace_get(self, limit: int = 100, since_start: bool = True) -> dict[str, Any]:
        effective_limit = self.config.max_trace_entries if since_start else limit
        trace_response = self._forward("get_trace", self.backend.get_trace(effective_limit))
        trace_items = trace_response.get("result", {}).get("trace", [])
        if not isinstance(trace_items, list):
            trace_items = []
        start_head = self.state.trace_start_head if since_start else 0
        if since_start:
            trace_items = [
                item for item in trace_items
                if isinstance(item, dict) and isinstance(item.get("index"), int) and int(item["index"]) >= start_head
            ]
        if limit > 0:
            trace_items = trace_items[-limit:]
        return self._response(
            "trace_get",
            {
                "trace": trace_items,
                "since_start": since_start,
                "trace_start_head": self.state.trace_start_head,
                "trace_head": self.state.trace_head,
            },
        )

    def annotate(
        self,
        address: str,
        note: str,
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        annotation = Annotation(
            annotation_id=f"a-{sum(len(items) for items in self.annotations.values()) + 1}",
            address=address,
            note=note,
            tags=list(tags or []),
        )
        self.annotations.setdefault(address, []).append(annotation)
        return self._response("annotate", annotation.to_dict())

    def list_annotations(self, address: str | None = None) -> dict[str, Any]:
        if address is None:
            values = [item.to_dict() for items in self.annotations.values() for item in items]
        else:
            values = [item.to_dict() for item in self.annotations.get(address, [])]
        return self._response("list_annotations", {"annotations": values})

    def get_state(self) -> dict[str, Any]:
        self.state.capabilities = self.backend.capabilities()
        backend_state = self.backend.get_state()
        if isinstance(backend_state, dict) and isinstance(backend_state.get("state"), dict):
            self._merge_state(backend_state["state"])
        else:
            self._merge_state(backend_state)
        return self._response("get_state", self.state.to_dict())

    def capabilities(self) -> dict[str, Any]:
        self._merge_state(self.backend.get_state())
        return self._response("capabilities", {"capabilities": self.backend.capabilities()})

    def close(self) -> dict[str, Any]:
        _teardown_log("close start")
        self.backend.close()
        _teardown_log("close backend.close returned")
        self.breakpoints.clear()
        self.breakpoint_conditions.clear()
        self.watchpoints.clear()
        self._kernel_symbols = KernelSymbolCache()
        self.state.session_status = "closed"
        self.state.trace_active = False
        self.state.trace_kind = None
        self.state.trace_file = None
        _teardown_log("close done")
        return self._response("close", {})

    def _forward(self, command: str, payload: dict[str, Any]) -> dict[str, Any]:
        self._merge_state(payload.get("state") or {})
        return self._response(command, payload.get("result") or {})

    def _merge_state(self, payload: dict[str, Any]) -> None:
        if payload and "stop_reason" not in payload and (
            "session_status" in payload or "pc" in payload or "status" in payload
        ):
            self.state.stop_reason = None
            self.state.watchpoint = None
            self.state.syscall = None
            self.state.syscall_number = None
            self.state.syscall_fd = None
        for key, value in payload.items():
            if hasattr(self.state, key):
                setattr(self.state, key, value)

    def _response(self, command: str, result: dict[str, Any]) -> dict[str, Any]:
        return {
            "ok": True,
            "command": command,
            "state": self.state.to_dict(),
            "result": result,
        }

    @staticmethod
    def _parse_address(address: int | str) -> int:
        if isinstance(address, bool):
            raise InvalidStateError(f"invalid address: {address!r}")
        if isinstance(address, int):
            return address
        try:
            return int(address, 0)
        except Exception as exc:  # noqa: BLE001
            raise InvalidStateError(f"invalid address: {address!r}") from exc

    @staticmethod
    def _parse_optional_address(value: Any) -> int | None:
        if not isinstance(value, str):
            return None
        try:
            return int(value, 0)
        except Exception:
            return None

    @staticmethod
    def _parse_optional_int(value: Any) -> int | None:
        if isinstance(value, int):
            return value
        if not isinstance(value, str) or value == "":
            return None
        try:
            return int(value, 0)
        except ValueError:
            try:
                return int(value, 16)
            except ValueError:
                return None

    @staticmethod
    def _read_elf_type(target: str) -> str:
        result = subprocess.run(
            ["readelf", "-h", target],
            check=True,
            capture_output=True,
            text=True,
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("Type:"):
                if "DYN" in line:
                    return "DYN"
                if "EXEC" in line:
                    return "EXEC"
                break
        return "EXEC"

    @staticmethod
    def _read_elf_symbols(
        target: str,
        *,
        elf_type: str,
        load_base: int,
        max_count: int,
        name_filter: str | None,
    ) -> list[dict[str, Any]]:
        result = subprocess.run(
            ["readelf", "-Ws", target],
            check=True,
            capture_output=True,
            text=True,
        )
        items: list[dict[str, Any]] = []
        current_table: str | None = None
        needle = name_filter.lower() if isinstance(name_filter, str) and name_filter else None
        for raw in result.stdout.splitlines():
            line = raw.strip()
            if line.startswith("Symbol table '"):
                start = line.find("'") + 1
                end = line.find("'", start)
                current_table = line[start:end] if start > 0 and end > start else None
                continue
            if not line or line.startswith("Num:") or ":" not in line:
                continue
            parts = line.split(None, 7)
            if len(parts) < 8:
                continue
            value, size, sym_type, bind, vis, ndx, name = parts[1], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7]
            if needle and needle not in name.lower():
                continue
            if ndx == "UND":
                loaded_address = None
            else:
                try:
                    symbol_addr = int(value, 16)
                except ValueError:
                    continue
                loaded_address = symbol_addr if elf_type == "EXEC" else load_base + symbol_addr
            items.append(
                {
                    "name": name,
                    "table": current_table,
                    "value": f"0x{value.lower()}",
                    "loaded_address": None if loaded_address is None else hex(loaded_address),
                    "size": int(size) if size.isdigit() else 0,
                    "type": sym_type,
                    "bind": bind,
                    "visibility": vis,
                    "section": ndx,
                }
            )
            if len(items) >= max_count:
                break
        return items

    @staticmethod
    def _read_plt_symbols(
        target: str,
        *,
        elf_type: str,
        load_base: int,
        max_count: int,
        name_filter: str | None,
        existing_names: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        result = subprocess.run(
            ["objdump", "-d", "-j", ".plt", "-j", ".plt.sec", target],
            check=True,
            capture_output=True,
            text=True,
        )
        items: list[dict[str, Any]] = []
        seen = set(existing_names or ())
        needle = name_filter.lower() if isinstance(name_filter, str) and name_filter else None
        for raw in result.stdout.splitlines():
            line = raw.strip()
            if not line or "<" not in line or ">:" not in line:
                continue
            left, rest = line.split("<", 1)
            name = rest.split(">:", 1)[0].strip()
            if name in {".plt", ".plt.got", ".plt.sec"}:
                continue
            if needle and needle not in name.lower():
                continue
            if name in seen:
                continue
            try:
                symbol_addr = int(left, 16)
            except ValueError:
                continue
            loaded_address = symbol_addr if elf_type == "EXEC" else load_base + symbol_addr
            items.append(
                {
                    "name": name,
                    "table": ".plt",
                    "value": f"0x{symbol_addr:x}",
                    "loaded_address": hex(loaded_address),
                    "size": 0,
                    "type": "FUNC",
                    "bind": "GLOBAL",
                    "visibility": "DEFAULT",
                    "section": ".plt",
                }
            )
            seen.add(name)
            if len(items) >= max_count:
                break
        return items

    def _read_loaded_module_symbols(
        self,
        *,
        regions: Any,
        max_count: int,
        name_filter: str | None,
        module_filter: str | None,
        exclude_paths: set[str],
    ) -> list[dict[str, Any]]:
        modules = self._resolve_loaded_modules(regions, module_filter=module_filter, exclude_paths=exclude_paths)
        items: list[dict[str, Any]] = []
        for module in modules:
            if len(items) >= max_count:
                break
            path = module["path"]
            try:
                elf_type = self._read_elf_type(path)
                module_symbols = self._read_elf_symbols(
                    path,
                    elf_type=elf_type,
                    load_base=int(module["load_base"]),
                    max_count=max_count - len(items),
                    name_filter=name_filter,
                )
            except Exception:
                continue
            for symbol in module_symbols:
                symbol["module"] = module["name"]
                symbol["module_path"] = path
                items.append(symbol)
                if len(items) >= max_count:
                    break
        return items

    def _resolve_module(self, module: str) -> dict[str, Any]:
        if self._is_system_mode():
            modules = self._ensure_kernel_modules()
            norm = normalize_module_name(module)
            info = modules.get(norm)
            if info is None:
                available = ", ".join(sorted(modules)[:10]) or "none"
                raise InvalidStateError(f"kernel module not loaded: {module} (loaded: {available})")
            return {
                "path": str(info.get("path") or f"/sys/module/{norm}"),
                "name": norm,
                "load_base": int(info["load_base"]),
                "sections": dict(info.get("sections") or {}),
            }
        regions = self.list_memory_maps()["result"].get("maps", {}).get("regions", [])
        if not isinstance(regions, list):
            raise InvalidStateError(f"module not found in memory maps: {module}")
        matches: dict[str, dict[str, Any]] = {}
        for region in regions:
            if not isinstance(region, dict):
                continue
            path_value = region.get("path") or region.get("name")
            if not isinstance(path_value, str):
                continue
            path = path_value.strip()
            if path == "" or path.startswith("["):
                continue
            path_real = os.path.realpath(path)
            name = os.path.basename(path_real)
            if not self._module_name_matches(module, path, name):
                continue
            start = self._parse_optional_address(region.get("start"))
            offset = self._parse_optional_int(region.get("offset"))
            if start is None:
                continue
            load_base = start - (offset or 0)
            existing = matches.get(path_real)
            if existing is None or load_base < int(existing["load_base"]):
                matches[path_real] = {"path": path_real, "name": name, "load_base": load_base}
        exact = sorted(matches.values(), key=lambda item: (str(item["name"]), int(item["load_base"])))
        if not exact:
            raise InvalidStateError(f"module not found in memory maps: {module}")
        if len({str(item["path"]) for item in exact}) > 1:
            names = ", ".join(str(item["path"]) for item in exact[:5])
            raise InvalidStateError(f"ambiguous module {module!r}; matches: {names}")
        return exact[0]

    def _resolve_symbol_breakpoint(self, symbol: str, module: str | None) -> tuple[int, dict[str, Any]]:
        if self._is_system_mode():
            payload = self._system_symbols(
                max_count=4096,
                name_filter=symbol,
                module_filter=module,
                include_modules=(module is not None),
            )["result"]
            candidates = payload.get("symbols", [])
            if module is not None:
                resolved_module = self._resolve_module(module)
                module_base = hex(int(resolved_module["load_base"]))
            else:
                module_base = payload.get("load_base", "0x0")
        elif module is None:
            payload = self.symbols(max_count=4096, name_filter=symbol)["result"]
            candidates = payload.get("symbols", [])
            module_base = payload.get("load_base", "0x0")
        else:
            resolved_module = self._resolve_module(module)
            module_base = hex(int(resolved_module["load_base"]))
            candidates = self._read_elf_symbols(
                str(resolved_module["path"]),
                elf_type=self._read_elf_type(str(resolved_module["path"])),
                load_base=int(resolved_module["load_base"]),
                max_count=4096,
                name_filter=symbol,
            )
            for item in candidates:
                item["module"] = resolved_module["name"]
                item["module_path"] = resolved_module["path"]

        exact = [
            item
            for item in candidates
            if isinstance(item, dict) and self._symbol_name_matches(str(item.get("name", "")), symbol)
        ]
        resolved_by_address: dict[str, dict[str, Any]] = {}
        for item in exact:
            loaded_address = item.get("loaded_address")
            if isinstance(loaded_address, str):
                resolved_by_address.setdefault(loaded_address.lower(), item)
        resolved = list(resolved_by_address.values())
        if not resolved:
            raise InvalidStateError(f"symbol not found or not loaded: {symbol}")
        if len(resolved) > 1:
            names = ", ".join(str(item.get("name")) for item in resolved[:5])
            raise InvalidStateError(f"ambiguous symbol {symbol!r}; matches: {names}")

        item = resolved[0]
        address = self._parse_address(str(item["loaded_address"]))
        payload: dict[str, Any] = {
            "symbol": symbol,
            "matched_symbol": item.get("name"),
            "module_base": module_base,
            "symbol_value": item.get("value"),
        }
        if module is not None:
            payload["module"] = module
            payload["module_path"] = item.get("module_path")
        elif item.get("module") is not None:
            payload["module"] = item.get("module")
            payload["module_path"] = item.get("module_path")
        return address, payload

    @staticmethod
    def _module_name_matches(requested: str, path: str, name: str) -> bool:
        requested_text = requested.strip()
        requested_real = os.path.realpath(requested_text)
        requested_base = os.path.basename(requested_real)
        path_real = os.path.realpath(path)
        path_base = os.path.basename(path_real)
        return (
            path == requested_text
            or path_real == requested_real
            or name == requested_base
            or path_base == requested_base
            or path_base.startswith(f"{requested_base}.")
        )

    @staticmethod
    def _symbol_name_matches(candidate: str, requested: str) -> bool:
        return candidate == requested or candidate.split("@", 1)[0] == requested

    @staticmethod
    def _resolve_loaded_modules(
        regions: Any,
        *,
        module_filter: str | None,
        exclude_paths: set[str],
    ) -> list[dict[str, Any]]:
        if not isinstance(regions, list):
            return []
        needle = module_filter.lower() if isinstance(module_filter, str) and module_filter else None
        modules: dict[str, dict[str, Any]] = {}
        for region in regions:
            if not isinstance(region, dict):
                continue
            path_value = region.get("path") or region.get("name")
            if not isinstance(path_value, str):
                continue
            path = path_value.strip()
            if path == "" or path.startswith("[") or not os.path.exists(path):
                continue
            path_real = os.path.realpath(path)
            if path_real in exclude_paths:
                continue
            name = os.path.basename(path_real)
            if needle and needle not in path_real.lower() and needle not in name.lower():
                continue
            start = AnalysisSession._parse_optional_address(region.get("start"))
            offset = AnalysisSession._parse_optional_int(region.get("offset"))
            if start is None:
                continue
            load_base = start - (offset or 0)
            existing = modules.get(path_real)
            if existing is None or load_base < int(existing["load_base"]):
                modules[path_real] = {"path": path_real, "name": name, "load_base": load_base}
        return sorted(modules.values(), key=lambda item: (str(item["name"]), int(item["load_base"])))

    @staticmethod
    def _resolve_pie_bases(target: str, regions: Any) -> list[int]:
        if not isinstance(regions, list):
            return []
        target_real = os.path.realpath(target)
        target_name = os.path.basename(target_real)

        def parse_addr(value: Any) -> int | None:
            if isinstance(value, str):
                try:
                    return int(value, 16)
                except ValueError:
                    return None
            return None

        def parse_offset(value: Any) -> int | None:
            if isinstance(value, int):
                return value
            if isinstance(value, str):
                try:
                    return int(value, 16)
                except ValueError:
                    try:
                        return int(value, 10)
                    except ValueError:
                        return None
            return None

        def normalize_path(value: Any) -> str:
            if not isinstance(value, str):
                return ""
            text = value.strip()
            if text == "" or text.startswith("["):
                return ""
            return text

        exact_path_zero_offset: list[int] = []
        exact_path_any_offset: list[int] = []
        basename_zero_offset: list[int] = []
        basename_any_offset: list[int] = []
        legacy_contains: list[int] = []

        for region in regions:
            if not isinstance(region, dict):
                continue
            start = parse_addr(region.get("start"))
            if start is None:
                continue
            path = normalize_path(region.get("path"))
            if path == "":
                path = normalize_path(region.get("name"))
            if path == "":
                continue
            offset = parse_offset(region.get("offset"))

            path_real = os.path.realpath(path)
            is_exact_path = path_real == target_real
            is_basename = os.path.basename(path_real) == target_name
            is_legacy_contains = target_name in path
            is_offset_zero = offset == 0 if offset is not None else False

            if is_exact_path and is_offset_zero:
                exact_path_zero_offset.append(start)
            elif is_exact_path:
                exact_path_any_offset.append(start)
            elif is_basename and is_offset_zero:
                basename_zero_offset.append(start)
            elif is_basename:
                basename_any_offset.append(start)
            elif is_legacy_contains:
                legacy_contains.append(start)

        if exact_path_zero_offset:
            return exact_path_zero_offset
        if exact_path_any_offset:
            return exact_path_any_offset
        if basename_zero_offset:
            return basename_zero_offset
        if basename_any_offset:
            return basename_any_offset
        return legacy_contains

    def _read_pointer(self, address: int, pointer_size: int) -> int | None:
        try:
            payload = self.read_memory(hex(address), pointer_size)
        except Exception:
            return None
        result = payload.get("result", {})
        if not isinstance(result, dict):
            return None
        value_hex = result.get("bytes")
        if not isinstance(value_hex, str):
            return None
        try:
            raw = bytes.fromhex(value_hex)
        except ValueError:
            return None
        if len(raw) < pointer_size:
            return None
        return int.from_bytes(raw[:pointer_size], byteorder="little", signed=False)

    def _build_symbol_lookup(self) -> list[tuple[int, str]]:
        if self._is_system_mode():
            # Strictly passive: never resume the VM during backtrace().
            return self._kernel_symbols.lookup_table()
        try:
            payload = self.symbols(max_count=4096)
        except Exception:
            return []
        raw_symbols = payload.get("result", {}).get("symbols", [])
        if not isinstance(raw_symbols, list):
            return []
        pairs: list[tuple[int, str]] = []
        for item in raw_symbols:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            loaded = item.get("loaded_address")
            if not isinstance(name, str) or not isinstance(loaded, str):
                continue
            addr = self._parse_optional_address(loaded)
            if addr is None:
                continue
            pairs.append((addr, name))
        pairs.sort(key=lambda entry: entry[0])
        return pairs

    def _format_bt_frame(
        self,
        *,
        index: int,
        pc: int,
        sp: int | None,
        fp: int | None,
        symbol_table: list[tuple[int, str]],
    ) -> dict[str, Any]:
        symbol_name, offset = self._lookup_symbol(pc, symbol_table)
        frame: dict[str, Any] = {
            "index": index,
            "pc": hex(pc),
            "symbol": symbol_name,
            "offset": offset,
        }
        if sp is not None:
            frame["sp"] = hex(sp)
        if fp is not None:
            frame["fp"] = hex(fp)
        return frame

    @staticmethod
    def _lookup_symbol(pc: int, symbol_table: list[tuple[int, str]]) -> tuple[str | None, int | None]:
        if not symbol_table:
            return (None, None)
        candidate_addr: int | None = None
        candidate_name: str | None = None
        for addr, name in symbol_table:
            if addr > pc:
                break
            candidate_addr = addr
            candidate_name = name
        if candidate_addr is None or candidate_name is None:
            return (None, None)
        return (candidate_name, pc - candidate_addr)

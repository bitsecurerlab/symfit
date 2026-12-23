from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from dynamiq.errors import InvalidStateError
from dynamiq.kernel_symbols import (
    discover_kernel_files,
    normalize_module_name,
    parse_kallsyms,
    parse_module_query_output,
)
from dynamiq.mcp_server import InteractiveAnalysisMcpServer
from dynamiq.session import AnalysisSession


def test_normalize_module_name() -> None:
    assert normalize_module_name("/tmp/my-driver.ko") == "my_driver"
    assert normalize_module_name("vuln-mod.ko.xz") == "vuln_mod"
    assert normalize_module_name("target") == "target"


def test_parse_module_query_output() -> None:
    raw = (
        "my_mod 16384 0 - Live 0xffffffffa0000000 (O)\n"
        "__DQ_SECTIONS__\n"
        "M my_mod\n"
        ".text 0xffffffffa0000040\n"
        ".bss 0xffffffffa0003000\n"
        ".data 0xffffffffa0002000\n"
    )
    mods = parse_module_query_output(raw)
    assert "my_mod" in mods
    assert mods["my_mod"]["size"] == 16384
    assert mods["my_mod"]["load_base"] == 0xFFFFFFFFA0000040
    assert mods["my_mod"]["sections"] == {
        ".text": 0xFFFFFFFFA0000040,
        ".bss": 0xFFFFFFFFA0003000,
        ".data": 0xFFFFFFFFA0002000,
    }


def test_parse_kallsyms_filters_and_slide() -> None:
    raw = (
        "0000000000000000 T hidden_sym\n"
        "ffffffff81000000 T _text\n"
        "ffffffff81100200 T vfs_write\n"
        "ffffffffa00004b0 t tc_write\t[target]\n"
        "ffffffffa0000500 T target_main\t[target]\n"
    )
    all_syms = parse_kallsyms(raw)
    assert [s["name"] for s in all_syms] == ["_text", "vfs_write", "tc_write", "target_main"]
    assert all_syms[2]["module"] == "target"
    assert all_syms[2]["type"] == "FUNC"
    assert all_syms[2]["bind"] == "LOCAL"

    mod_only = parse_kallsyms(raw, module_filter="target", name_filter="write")
    assert [s["name"] for s in mod_only] == ["tc_write"]

    slid = parse_kallsyms("ffffffff81000000 T _text\n", kaslr_slide=0x200000)
    assert slid[0]["loaded_address"] == "0xffffffff81200000"


def test_discover_kernel_files(tmp_path: Path) -> None:
    (tmp_path / "bzImage").write_bytes(b"bz")
    (tmp_path / "vmlinux").write_bytes(b"elf")
    (tmp_path / "System.map").write_text("ffffffff81000000 T _text\n")

    found = discover_kernel_files(["-kernel", "bzImage", "-nographic"], cwd=str(tmp_path))
    assert found["kernel"] == str((tmp_path / "bzImage").resolve())
    assert found["vmlinux"] == str((tmp_path / "vmlinux").resolve())
    assert found["system_map"] == str((tmp_path / "System.map").resolve())


class FakeSystemSerialBackend:
    """Simulates a qemu-system backend with a serial shell and in-memory stack."""

    def __init__(self, *, registers: dict[str, str] | None = None, memory: dict[int, bytes] | None = None) -> None:
        self._stdout = ""
        self._registers = dict(registers or {})
        self._memory = dict(memory or {})
        self.set_breakpoints_calls: list[list[str]] = []
        self.resume_calls = 0
        self.status = "paused"

    def start(self, target, args, cwd, qemu_config=None):  # noqa: ANN001
        del target, args, cwd, qemu_config
        self.status = "paused"

    def write_stdin(self, data: str | bytes, symbolic: bool = False) -> dict[str, Any]:
        del symbolic
        text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
        # Extract token from: echo __DQ_""<tok>_B__; <cmd>; echo __DQ_""<tok>_E__
        self._stdout += text  # simulate tty echo
        import re

        m = re.search(r'__DQ_""([0-9a-f]+)_B__;\s*(.*?);\s*echo __DQ_""\1_E__', text)
        if m:
            tok, cmd = m.group(1), m.group(2)
            body = self._eval_cmd(cmd)
            self._stdout += f"__DQ_{tok}_B__\n{body}\n__DQ_{tok}_E__\n/ # "
        return {"state": {}, "result": {"written": len(text)}}

    def _eval_cmd(self, cmd: str) -> str:
        if "/proc/modules" in cmd:
            return (
                "target 16384 0 - Live 0xffffffffa0000000 (O)\n"
                "__DQ_SECTIONS__\n"
                "M target\n"
                ".text 0xffffffffa0000000\n"
                ".bss 0xffffffffa0003000"
            )
        if "/proc/kallsyms" in cmd:
            return (
                "ffffffff81000000 T _text\n"
                "ffffffff81100200 T vfs_write\n"
                "ffffffffa0000100 t tc_write\t[target]\n"
                "ffffffffa0000500 T target_main\t[target]"
            )
        return ""

    def read_stdout(self, cursor: int = 0, max_chars: int = 4096) -> dict[str, Any]:
        chunk = self._stdout[cursor : cursor + max_chars]
        return {"state": {}, "result": {"data": chunk, "cursor": cursor + len(chunk), "eof": False}}

    def resume(self, timeout: float) -> dict[str, Any]:
        del timeout
        self.resume_calls += 1
        self.status = "running"
        return {"state": {"session_status": "running"}, "result": {}}

    def pause(self, timeout: float) -> dict[str, Any]:
        del timeout
        self.status = "paused"
        return {"state": {"session_status": "paused"}, "result": {}}

    def set_breakpoints(self, addresses: list[str], conditions=None) -> dict[str, Any]:  # noqa: ANN001
        del conditions
        self.set_breakpoints_calls.append(list(addresses))
        return {"state": {}, "result": {"breakpoints": list(addresses)}}

    def get_registers(self, names=None) -> dict[str, Any]:  # noqa: ANN001
        del names
        return {"state": {"session_status": self.status}, "result": {"registers": dict(self._registers)}}

    def read_memory(self, address: str, size: int, address_space: str | None = None) -> dict[str, Any]:
        del address_space
        addr = int(address, 0)
        data = self._memory.get(addr, b"\x00" * size)
        return {"state": {}, "result": {"address": address, "size": size, "bytes": data[:size].hex()}}

    def restore_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        return {"state": {"session_status": "paused"}, "result": {"snapshot_id": snapshot_id, "status": "restored"}}

    def get_state(self) -> dict[str, Any]:
        return {
            "session_status": self.status,
            "qemu_mode": "system",
            "launched_qemu_path": "/repo/build/symfit/x86_64-softmmu/symfit-system-x86_64",
            "launched_qemu_system_path": "/repo/build/symfit/x86_64-softmmu/symfit-system-x86_64",
            "capabilities": self.capabilities(),
        }

    def capabilities(self) -> dict[str, bool]:
        return {"pause_resume": True, "read_registers": True, "read_memory": True, "restore_snapshot": True}

    def close(self) -> None:
        self.status = "closed"


def _u64(v: int) -> bytes:
    return v.to_bytes(8, "little")


def test_system_session_module_offset_symbol_maps_and_passive_bt() -> None:
    stack = {
        0xFFFFC90000010000: _u64(0xFFFFC90000010020),
        0xFFFFC90000010008: _u64(0xFFFFFFFFA0000140),  # tc_write + 0x40
        0xFFFFC90000010020: _u64(0x0),
        0xFFFFC90000010028: _u64(0xFFFFFFFF81100250),  # vfs_write + 0x50
    }
    backend = FakeSystemSerialBackend(
        registers={"rip": "0xffffffffa0000510", "rbp": "0xffffc90000010000", "rsp": "0xffffc9000000fff0"},
        memory=stack,
    )
    session = AnalysisSession(backend=backend)
    session.start("qemu-system", qemu_config={"mode": "system", "qemu_args": []})

    # 1. bp_add(module, offset) resolves /sys/module/target/sections/.text automatically
    bp1 = session.bp_add(module="target", offset="0x5f0")["result"]
    assert bp1["address"] == "0xffffffffa00005f0"
    assert bp1["armed"] is True
    assert bp1["resolved"]["module"] == "target"
    assert bp1["resolved"]["module_base"] == "0xffffffffa0000000"

    # 2. bp_add(symbol=...) resolves from /proc/kallsyms; syms() caches all returned symbols
    bp2 = session.bp_add(symbol="tc_write")["result"]
    assert bp2["address"] == "0xffffffffa0000100"
    syms_res = session.symbols(max_count=50)["result"]
    assert {item["name"] for item in syms_res["symbols"]} >= {"vfs_write", "tc_write", "target_main"}

    # 3. maps() returns loaded kernel modules + sections
    maps_res = session.list_memory_maps()["result"]
    regions = maps_res["maps"]["regions"]
    assert len(regions) == 1
    assert regions[0]["name"] == "target"
    assert regions[0]["sections"][".bss"] == "0xffffffffa0003000"

    # 4. At a breakpoint stop, guest_exec refuses to resume the VM, and bt() is strictly passive
    session.state.stop_reason = "breakpoint"
    resumes_before = backend.resume_calls
    with pytest.raises(InvalidStateError, match="breakpoint"):
        session.guest_exec("echo hi")

    bt = session.backtrace(max_frames=8)["result"]
    assert backend.resume_calls == resumes_before  # strictly passive!
    assert bt["pointer_size"] == 8
    frames = bt["frames"]
    assert frames[0]["symbol"] == "target_main [target]"
    assert frames[0]["offset"] == 0x10
    assert frames[1]["symbol"] == "tc_write [target]"
    assert frames[1]["offset"] == 0x40
    assert frames[2]["symbol"] == "vfs_write"
    assert frames[2]["offset"] == 0x50

    # 5. restore_snapshot clears cached live modules
    assert session._kernel_symbols.modules_queried is True
    session.restore_snapshot("snap1")
    assert session._kernel_symbols.modules_queried is False


def test_mcp_start_system_forwards_symbol_hints() -> None:
    captured: dict[str, Any] = {}

    class _FakeSession:
        def start(self, target, args, cwd, qemu_config=None):  # noqa: ANN001
            captured["target"] = target
            captured["qemu_config"] = dict(qemu_config or {})
            return {"command": "start", "result": {"target": target}, "state": {"qemu_mode": "system"}}

    server = InteractiveAnalysisMcpServer(
        session_factory=lambda: _FakeSession(),  # type: ignore[arg-type]
        profile="full",
    )
    resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "start_system",
                "arguments": {
                    "arch": "x86_64",
                    "qemu_args": ["-nographic"],
                    "vmlinux": "/tmp/vmlinux",
                    "system_map": "/tmp/System.map",
                    "modules": {"target": "/tmp/target.ko"},
                },
            },
        }
    )
    assert resp is not None and not resp["result"]["isError"]
    assert captured["qemu_config"]["vmlinux"] == "/tmp/vmlinux"
    assert captured["qemu_config"]["system_map"] == "/tmp/System.map"
    assert captured["qemu_config"]["modules"] == {"target": "/tmp/target.ko"}


def test_bare_metal_host_symbols_do_not_query_linux_guest(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    smap = tmp_path / "System.map"
    smap.write_text("0000000040080020 T goal\n000000004008005c T dispatch\n")

    backend = FakeSystemSerialBackend()
    session = AnalysisSession(backend=backend)
    session.start(target="qemu-system", qemu_config={"mode": "system", "system_map": str(smap)})

    def _forbid_guest_exec(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("guest_exec must not be called when resolving host symbols without module_filter")

    monkeypatch.setattr(AnalysisSession, "guest_exec", _forbid_guest_exec)
    res = session.symbols(name_filter="goal")["result"]
    assert len(res["symbols"]) == 1
    assert res["symbols"][0]["name"] == "goal"
    assert res["symbols"][0]["loaded_address"] == "0x40080020"

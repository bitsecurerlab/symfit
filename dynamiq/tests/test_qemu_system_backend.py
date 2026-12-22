from __future__ import annotations

import pytest

from dynamiq.backends.qemu_system_instrumented import QemuSystemInstrumentedBackend
from dynamiq.errors import InvalidStateError, SessionTimeoutError
from dynamiq.qemu_system import QemuSystemLaunchConfig


class FakeProcessRunner:
    def __init__(self) -> None:
        self.summary: str | None = None

    def exited_summary(self) -> str | None:
        return self.summary

class FakeRpc:
    def __init__(self) -> None:
        self.requests: list[tuple[str, dict]] = []

    def request(self, method: str, params: dict | None = None, timeout: float | None = None) -> dict:
        del timeout
        self.requests.append((method, dict(params or {})))
        if method == "begin_value_query_capture":
            return {"status": "started"}
        return {
            "status": "complete",
            "selected_profile": "full-path-and-loads",
            "relaxation_attempts": [{
                "profile": "full-path-and-loads", "status": "success",
            }],
            "candidates": [],
        }



def test_system_backend_default_capabilities() -> None:
    backend = QemuSystemInstrumentedBackend()
    caps = backend._default_capabilities()
    assert caps.pause_resume is True
    assert caps.read_registers is True
    assert caps.read_memory is True
    assert caps.disassemble is True
    # softmmu has no /proc-style maps or branch/memory/syscall tracing; the
    # defaults must not overclaim before the RPC handshake corrects them.
    assert caps.list_memory_maps is False
    assert caps.take_snapshot is True
    assert caps.restore_snapshot is True
    assert caps.trace_basic_block is True
    assert caps.trace_branch is False
    assert caps.trace_memory is False
    assert caps.trace_syscall is False
    assert caps.run_until_address is True
    assert caps.single_step is True
    assert caps.watchpoints is True


def test_system_backend_initial_state() -> None:
    backend = QemuSystemInstrumentedBackend()
    assert backend._started is False
    assert backend._state["session_status"] == "not_started"
    assert backend._state["qemu_mode"] == "system"
    assert backend._state["backend"] == "qemu_system_instrumented"


def test_system_backend_capabilities_method() -> None:
    backend = QemuSystemInstrumentedBackend()
    caps = backend.capabilities()
    assert isinstance(caps, dict)
    assert caps["pause_resume"] is True
    assert caps["read_registers"] is True
    assert caps["read_memory"] is True

def test_system_backend_forwards_value_query_capture_and_auto_relaxation() -> None:
    rpc = FakeRpc()
    backend = QemuSystemInstrumentedBackend(instrumentation_rpc_client=rpc)
    backend._started = True

    assert backend.begin_value_query_capture()["result"]["status"] == "started"
    backend.query_value_range("0x12", lo=1, hi=9, base=1)
    backend.query_value_eq("0x12", target=7)

    requests = [item for item in rpc.requests if item[0] != "query_status"]
    assert requests == [
        ("begin_value_query_capture", {}),
        ("query_value_range", {
            "label": "0x12", "lo": "0x1", "hi": "0x9",
            "base": "0x1", "relaxation": "auto",
        }),
        ("query_value_eq", {
            "label": "0x12", "target": "0x7", "relaxation": "auto",
        }),
    ]



def test_system_backend_write_stdin_supports_serial_and_rejects_symbolic() -> None:
    """System-mode backend forwards concrete writes to serial stdio and rejects symbolic stdin."""
    from dynamiq.errors import UnsupportedOperationError

    backend_no_runner = QemuSystemInstrumentedBackend()
    with pytest.raises(UnsupportedOperationError):
        backend_no_runner.write_stdin("test")

    written_chunks: list[bytes] = []

    class _SerialRunner(FakeProcessRunner):
        def write_stdin(self, data: str | bytes) -> int:
            raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
            written_chunks.append(raw)
            return len(raw)

    backend = QemuSystemInstrumentedBackend(process_runner=_SerialRunner())
    backend._started = True
    with pytest.raises(UnsupportedOperationError):
        backend.write_stdin("test", symbolic=True)
    res = backend.write_stdin("id\n")
    assert res["result"]["written"] == 3
    assert res["result"]["channel"] == "serial_stdio"
    assert written_chunks == [b"id\n"]


def test_system_backend_close_stdin() -> None:
    backend = QemuSystemInstrumentedBackend()
    result = backend.close_stdin()
    assert result["closed"] is True
    assert result["available"] is False

def test_system_backend_read_memory_rejects_invalid_address_space() -> None:
    backend = QemuSystemInstrumentedBackend()
    backend._started = True

    with pytest.raises(InvalidStateError, match="address_space must be either 'virtual' or 'physical'"):
        backend.read_memory("0x7c00", 2, address_space="guest")


def test_system_backend_read_memory_rejects_invalid_address_space() -> None:
    backend = QemuSystemInstrumentedBackend()
    backend._started = True

    with pytest.raises(InvalidStateError, match="address_space must be either 'virtual' or 'physical'"):
        backend.read_memory("0x7c00", 2, address_space="guest")


def test_system_backend_system_reset_not_implemented_without_qmp() -> None:
    """system_reset requires QMP controller."""
    from dynamiq.errors import UnsupportedOperationError
    backend = QemuSystemInstrumentedBackend()
    backend._started = True
    try:
        backend.system_reset()
        assert False, "Should have raised UnsupportedOperationError"
    except UnsupportedOperationError:
        pass


def test_system_backend_system_powerdown_not_implemented_without_qmp() -> None:
    """system_powerdown requires QMP controller."""
    from dynamiq.errors import UnsupportedOperationError
    backend = QemuSystemInstrumentedBackend()
    backend._started = True
    try:
        backend.system_powerdown()
        assert False, "Should have raised UnsupportedOperationError"
    except UnsupportedOperationError:
        pass


def test_system_launch_config_adds_qmp_socket_arg() -> None:
    config = QemuSystemLaunchConfig.from_config(
        qemu_config={
            "qemu_system_path": "/usr/bin/qemu-system-x86_64",
            "qemu_args": ["-machine", "pc"],
            "qmp_socket_path": "/tmp/dynamiq-qmp.sock",
        },
    )

    assert config.args == [
        "-machine",
        "pc",
        "-qmp",
        "unix:/tmp/dynamiq-qmp.sock,server,nowait",
    ]


def test_system_launch_config_does_not_duplicate_qmp_arg() -> None:
    config = QemuSystemLaunchConfig.from_config(
        qemu_config={
            "qemu_system_path": "/usr/bin/qemu-system-x86_64",
            "qemu_args": ["-qmp", "unix:/tmp/manual.sock,server,nowait"],
            "qmp_socket_path": "/tmp/auto.sock",
        },
    )

    assert config.args == ["-qmp", "unix:/tmp/manual.sock,server,nowait"]


def test_system_backend_socket_timeout_includes_qemu_exit_summary() -> None:
    runner = FakeProcessRunner()
    runner.summary = "qemu-system exited with code 1; stderr: bind qmp socket failed"
    backend = QemuSystemInstrumentedBackend(process_runner=runner)

    with pytest.raises(
        SessionTimeoutError,
        match=r"start timed out waiting for QMP socket after 0.2s: /tmp/qmp\.sock; qemu-system exited with code 1; stderr: bind qmp socket failed",
    ):
        backend._raise_launch_socket_timeout("/tmp/qmp.sock", 0.2, "QMP")


def test_system_set_breakpoints_maps_unsupported_rpc_to_unsupported_error() -> None:
    from dynamiq.errors import UnsupportedOperationError

    class _FakeRpc:
        def request(self, method: str, params=None, timeout: float = 5.0):
            raise RuntimeError("unsupported: set_breakpoints is not supported in system mode")

    backend = QemuSystemInstrumentedBackend(instrumentation_rpc_client=_FakeRpc())
    backend._started = True
    with pytest.raises(UnsupportedOperationError):
        backend.set_breakpoints(["0x7c00"])


def test_bp_run_steps_past_current_breakpoint_before_continuing() -> None:
    from dynamiq.session import AnalysisSession

    calls: list[tuple[str, object]] = []

    class _FakeBpBackend:
        def __init__(self) -> None:
            self.pc = "0x40080154"

        def start(self, target: str, args=None, cwd=None, qemu_config=None):
            return {"state": {"session_status": "paused", "pc": self.pc, "target": target}}

        def capabilities(self):
            return {"result": {"capabilities": {"read_registers": True}}}

        def get_state(self):
            return {"session_status": "paused", "pc": self.pc}

        def step(self, count: int = 1, timeout: float = 5.0):
            calls.append(("step", count))
            self.pc = "0x40080158"
            return {"result": {"pc": self.pc}, "state": {"session_status": "paused", "pc": self.pc}}

        def break_at_addresses(self, addresses: list[str], timeout: float = 5.0, max_steps: int = 10000):
            calls.append(("break_at_addresses", list(addresses)))
            self.pc = "0x40080124"
            return {
                "result": {"matched": True, "matched_address": self.pc},
                "state": {"session_status": "paused", "pc": self.pc},
            }

    sess = AnalysisSession(_FakeBpBackend())
    sess.start("qemu-system")
    sess.bp_add("0x40080154")
    sess.bp_add("0x40080124")
    resp = sess.bp_run(timeout=5.0)
    assert calls[0] == ("step", 1)
    assert calls[1][0] == "break_at_addresses"
    assert resp["result"]["matched_address"] == "0x40080124"


def test_system_set_breakpoints_sends_conditions_when_present() -> None:
    sent: list[tuple[str, object]] = []

    class _FakeRpc:
        def request(self, method: str, params=None, timeout: float = 5.0):
            sent.append((method, params))
            return {"breakpoints": [], "count": 2}

    backend = QemuSystemInstrumentedBackend(instrumentation_rpc_client=_FakeRpc())
    backend._started = True
    backend.set_breakpoints(["0x1000"])
    backend.set_breakpoints(["0x1000", "0x2000"], conditions={"0x2000": {"root": "0x7e3000", "privilege": 0}})
    assert sent[0] == ("set_breakpoints", {"addresses": ["0x1000"]})
    assert sent[1] == ("set_breakpoints", {"breakpoints": [
        {"address": "0x1000"},
        {"address": "0x2000", "root": "0x7e3000", "privilege": 0},
    ]})


def test_system_status_breakpoint_stop_sets_exact_pc() -> None:
    backend = QemuSystemInstrumentedBackend()
    backend._apply_runtime_status({"status": "paused", "stop_reason": "breakpoint",
                                   "breakpoint": {"address": "0xffffffffa00005f0"}})
    assert backend._state["stop_reason"] == "breakpoint"
    assert backend._state["pc"] == "0xffffffffa00005f0"


def test_session_bp_add_forwards_conditions_to_backend() -> None:
    from dynamiq.session import AnalysisSession

    calls: list[tuple[list[str], object]] = []

    class _Backend:
        def set_breakpoints(self, addresses, conditions=None):  # noqa: ANN001
            calls.append((list(addresses), conditions))
            return {"state": {}, "result": {}}

    session = AnalysisSession(backend=_Backend())
    session.bp_add("0x1000")
    out = session.bp_add("0x2000", root="0x7e3000", privilege=0)
    assert calls[0] == (["0x1000"], None)
    assert calls[1] == (["0x1000", "0x2000"], {"0x2000": {"root": "0x7e3000", "privilege": 0}})
    assert out["result"]["condition"] == {"root": "0x7e3000", "privilege": 0}
    session.bp_del("0x2000")
    assert calls[-1] == (["0x1000"], None)

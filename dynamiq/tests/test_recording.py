from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from dynamiq.mcp_server import InteractiveAnalysisMcpServer
from dynamiq.script_api import ScriptSession
from dynamiq.session import AnalysisSession
from dynamiq.instrumentation.recording import JSONLRecorder, RecordingBackend


class _Backend:
    def __init__(self) -> None:
        self.calls: list[tuple[str, object, bool]] = []

    def write_stdin(self, data: str | bytes, symbolic: bool = False,
                    **_kwargs: object) -> dict[str, object]:
        self.calls.append(("write_stdin", data, symbolic))
        size = len(data)
        return {"state": {"session_status": "paused"},
                "result": {"written": size, "symbolic": symbolic}}

    def close(self) -> None:
        self.calls.append(("close", None, False))


def _read_events(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_script_session_primitive_calls_are_recorded_without_changing_result(tmp_path: Path) -> None:
    log = tmp_path / "script.jsonl"
    backend = _Backend()
    with patch.dict("os.environ", {
        "DYNAMIQ_API_LOG": str(log),
        "DYNAMIQ_RUN_ID": "run-script",
        "DYNAMIQ_TASK_ID": "case_public",
        "DYNAMIQ_INTERFACE_HASH": "baseline",
    }, clear=False):
        session = ScriptSession(target="fake", backend=backend)
        response = session.write_stdin(b"abc", symbolic=True)
        session.close()

    assert response["result"]["written"] == 3
    assert backend.calls[0] == ("write_stdin", b"abc", True)
    events = _read_events(log)
    assert [event["operation"] for event in events] == ["write_stdin", "close"]
    assert events[0]["args"]["args"][0] == {"byte_length": 3, "hex_prefix": "616263", "truncated": False}
    assert events[0]["args"]["symbolic"] is True
    assert events[0]["task_id"] == "case_public"


def test_mcp_tool_calls_use_the_same_recorder_boundary(tmp_path: Path) -> None:
    log = tmp_path / "mcp.jsonl"
    backend = _Backend()
    with patch.dict("os.environ", {
        "DYNAMIQ_API_LOG": str(log),
        "DYNAMIQ_RUN_ID": "run-mcp",
        "DYNAMIQ_TASK_ID": "case_public",
        "DYNAMIQ_INTERFACE_HASH": "baseline",
    }, clear=False):
        server = InteractiveAnalysisMcpServer(
            session_factory=lambda: AnalysisSession(backend=backend)
        )
        response = server.handle_request({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "send_bytes", "arguments": {
                "data_hex": "414243", "symbolic": True,
            }},
        })
        server.shutdown()

    assert response is not None
    assert backend.calls[0] == ("write_stdin", b"ABC", True)
    events = _read_events(log)
    assert [event["operation"] for event in events] == ["write_stdin", "close"]
    assert events[0]["run_id"] == "run-mcp"


def test_recorder_redacts_secret_shaped_arguments(tmp_path: Path) -> None:
    log = tmp_path / "redacted.jsonl"
    backend = _Backend()
    with patch.dict("os.environ", {"DYNAMIQ_API_LOG": str(log)}, clear=False):
        session = AnalysisSession(backend=backend)
        session.backend.write_stdin(b"x", api_key="do-not-log")
        session.close()
    events = _read_events(log)
    assert events[0]["args"]["api_key"] == "[redacted]"


def test_recorder_failure_does_not_change_backend_result_or_exception(tmp_path: Path) -> None:
    class FailingBackend(_Backend):
        def explode(self) -> None:
            raise RuntimeError("backend failure")

    recorder = JSONLRecorder("/dev/full", run_id="r", task_id="t", interface_hash="i")
    backend = RecordingBackend(FailingBackend(), recorder)
    try:
        assert backend.write_stdin(b"ok")["result"]["written"] == 2
        try:
            backend.explode()
        except RuntimeError as exc:
            assert str(exc) == "backend failure"
        else:
            raise AssertionError("backend exception was swallowed")
    finally:
        recorder.close()


def test_analysis_session_can_restart_after_close_with_recording(tmp_path: Path) -> None:
    class RestartableBackend(_Backend):
        def start(self, **_kwargs: object) -> None:
            self.calls.append(("start", None, False))

        def capabilities(self) -> dict[str, object]:
            return {}

        def get_state(self) -> dict[str, object]:
            return {}

    log = tmp_path / "restart.jsonl"
    backend = RestartableBackend()
    with patch.dict("os.environ", {"DYNAMIQ_API_LOG": str(log)}, clear=False):
        session = AnalysisSession(backend=backend)
        session.start("fake")
        session.close()
        session.close()
        session.start("fake")
        session.close()
    assert [event["operation"] for event in _read_events(log)] == [
        "start", "capabilities", "get_state", "close",
        "start", "capabilities", "get_state", "close",
    ]
    assert [name for name, _, _ in backend.calls].count("start") == 2
    assert [name for name, _, _ in backend.calls].count("close") == 3


def test_recorder_caps_complete_event_including_arguments(tmp_path: Path) -> None:
    log = tmp_path / "bounded.jsonl"
    recorder = JSONLRecorder(log, run_id="r", task_id="t", interface_hash="i", max_event_bytes=1024)
    try:
        recorder.emit("large", ("x" * 40_000,), {}, 0.0, result={"ok": True})
    finally:
        recorder.close()
    raw = log.read_bytes()
    assert len(raw) <= 1024
    event = json.loads(raw)
    assert event["args"] == {"truncated": True}

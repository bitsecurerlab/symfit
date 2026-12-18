from __future__ import annotations

import contextvars
import json
import logging
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any


_REDACT_KEYS = ("password", "secret", "token", "credential", "api_key", "authorization")
_LOG = logging.getLogger(__name__)
_PARENT_CALL_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar("dynamiq_parent_call_id", default=None)
_UNSET: Any = object()


def get_parent_call_id() -> str | None:
    return _PARENT_CALL_ID.get()


def set_parent_call_id(call_id: str | None) -> contextvars.Token[str | None]:
    return _PARENT_CALL_ID.set(call_id)


def reset_parent_call_id(token: contextvars.Token[str | None]) -> None:
    _PARENT_CALL_ID.reset(token)


def _safe(value: Any, *, key: str = "", depth: int = 0) -> Any:
    if any(part in key.lower() for part in _REDACT_KEYS):
        return "[redacted]"
    if isinstance(value, bytes):
        return {"byte_length": len(value), "hex_prefix": value[:32].hex(),
                "truncated": len(value) > 32}
    if isinstance(value, str):
        return value if len(value) <= 1000 else value[:1000] + "…"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if depth >= 5:
        return f"<{type(value).__name__}>"
    if isinstance(value, dict):
        items = list(value.items())[:40]
        result = {str(item_key): _safe(item_value, key=str(item_key), depth=depth + 1)
                  for item_key, item_value in items}
        if len(value) > len(items):
            result["_truncated_items"] = len(value) - len(items)
        return result
    if isinstance(value, (list, tuple)):
        items = list(value)[:40]
        result = [_safe(item, depth=depth + 1) for item in items]
        if len(value) > len(items):
            result.append({"_truncated_items": len(value) - len(items)})
        return result
    return repr(value)[:500]


class JSONLRecorder:
    """Optional append-only primitive-call recorder; makes no backend queries."""

    def __init__(self, path: str | Path, *, run_id: str, task_id: str,
                 interface_hash: str, max_event_bytes: int = 16384) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.task_id = task_id
        self.interface_hash = interface_hash
        self.max_event_bytes = max_event_bytes
        if max_event_bytes < 512:
            raise ValueError("max_event_bytes must be at least 512")
        self.session_id = uuid.uuid4().hex[:12]
        self._lock = threading.Lock()
        self._seq = 0
        self._last_state: Any = None
        self._fd = os.open(self.path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)

    def emit(self, operation: str, args: tuple[Any, ...], kwargs: dict[str, Any],
             started: float, result: Any = None, error: BaseException | None = None,
             *, layer: str = "dynamiq", call_id: str | None = None,
             parent_call_id: Any = _UNSET) -> None:
        with self._lock:
            self._seq += 1
            before = self._last_state
            after = result.get("state") if isinstance(result, dict) else None
            if isinstance(after, dict):
                self._last_state = after.get("session_status", after.get("status"))
            resolved_parent = _PARENT_CALL_ID.get() if parent_call_id is _UNSET else parent_call_id
            event = {
                "schema_version": 1,
                "run_id": self.run_id,
                "task_id": self.task_id,
                "interface_hash": self.interface_hash,
                "session_id": self.session_id,
                "seq": self._seq,
                "layer": layer,
                "call_id": call_id or f"backend-{self.session_id}-{self._seq}",
                "parent_call_id": resolved_parent,
                "operation": operation,
                "args": _safe({"args": args, **kwargs}),
                "state_before": before,
                "state_after": self._last_state,
                "result_status": "error" if error else "ok",
                "error_type": type(error).__name__ if error else None,
                "result_summary": _safe(result),
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
            }
            try:
                encoded = (json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                if len(encoded) > self.max_event_bytes:
                    event["args"] = {"truncated": True}
                    event["result_summary"] = {"truncated": True}
                    encoded = (json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                if len(encoded) > self.max_event_bytes:
                    # Metadata can contain caller-controlled identifiers. Keep a small,
                    # valid JSONL record even when those fields are unusually large.
                    compact = {"schema_version": 1, "run_id": self.run_id[:64],
                               "task_id": self.task_id[:64], "interface_hash": self.interface_hash[:64],
                               "session_id": self.session_id, "seq": self._seq,
                               "operation": operation[:64], "result_status": "error" if error else "ok",
                               "event_truncated": True}
                    encoded = (json.dumps(compact, separators=(",", ":")) + "\n").encode("utf-8")
                if len(encoded) > self.max_event_bytes:
                    raise ValueError("max_event_bytes is too small for recorder metadata")
                if self._fd < 0:
                    return
                view = memoryview(encoded)
                while view:
                    written = os.write(self._fd, view)
                    if written <= 0:
                        raise OSError("short write while recording Dynamiq call")
                    view = view[written:]
            except Exception:
                _LOG.exception("Dynamiq call recording failed; preserving backend behavior")

    def close(self) -> None:
        with self._lock:
            if self._fd >= 0:
                fd, self._fd = self._fd, -1
                try:
                    os.close(fd)
                except OSError:
                    _LOG.exception("Dynamiq call recorder close failed")

    def reopen(self) -> None:
        with self._lock:
            if self._fd < 0:
                try:
                    self._fd = os.open(self.path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
                except OSError:
                    _LOG.exception("Dynamiq call recorder reopen failed")


class RecordingBackend:
    """Transparent backend proxy that records each primitive and preserves results."""

    def __init__(self, backend: Any, recorder: JSONLRecorder) -> None:
        self._backend = backend
        self._recorder = recorder

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._backend, name)
        if not callable(attr):
            return attr

        def recorded(*args: Any, **kwargs: Any) -> Any:
            started = time.monotonic()
            if name == "start":
                self._recorder.reopen()
            try:
                result = attr(*args, **kwargs)
            except BaseException as exc:
                self._recorder.emit(name, args, kwargs, started, error=exc)
                if name == "close":
                    self._recorder.close()
                raise
            self._recorder.emit(name, args, kwargs, started, result=result)
            if name == "close":
                self._recorder.close()
            return result
        return recorded


def from_environment(backend: Any) -> Any:
    path = os.environ.get("DYNAMIQ_API_LOG")
    if not path or isinstance(backend, RecordingBackend):
        return backend
    recorder = JSONLRecorder(
        path,
        run_id=os.environ.get("DYNAMIQ_RUN_ID", "unknown"),
        task_id=os.environ.get("DYNAMIQ_TASK_ID", "unknown"),
        interface_hash=os.environ.get("DYNAMIQ_INTERFACE_HASH", "baseline"),
    )
    return RecordingBackend(backend, recorder)

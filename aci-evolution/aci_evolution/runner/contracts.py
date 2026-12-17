from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Protocol


@dataclass(frozen=True, slots=True)
class RunSpec:
    task_id: str
    interface_hash: str
    public_workspace: Path
    artifacts_dir: Path
    model: str
    run_id: str
    time_limit_s: int = 900
    token_budget: int | None = None
    qemu_user_path: Path | None = None
    interface_dir: Path | None = None
    reasoning_effort: str | None = None

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", self.run_id):
            raise ValueError("run_id must be a safe path component")
        if self.time_limit_s < 1:
            raise ValueError("time_limit_s must be positive")
        if self.token_budget is not None and self.token_budget < 1:
            raise ValueError("token_budget must be positive when provided")


def run_specification_fingerprint(spec: RunSpec, binary_sha256: str,
                                 task_manifest_sha256: str) -> str:
    qemu_path = spec.qemu_user_path.resolve() if spec.qemu_user_path else None
    qemu_sha256 = None
    if qemu_path is not None and qemu_path.is_file():
        digest = hashlib.sha256()
        with qemu_path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        qemu_sha256 = digest.hexdigest()
    payload = {
        "task_id": spec.task_id, "run_id": spec.run_id,
        "interface_hash": spec.interface_hash, "model": spec.model,
        "time_limit_s": spec.time_limit_s, "token_budget": spec.token_budget,
        "binary_sha256": binary_sha256,
        "task_manifest_sha256": task_manifest_sha256,
        "qemu_user_path": str(qemu_path) if qemu_path else None,
        "qemu_user_sha256": qemu_sha256,
        "interface_dir": str(spec.interface_dir.resolve()) if spec.interface_dir else None,
        "reasoning_effort": spec.reasoning_effort,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class RunResult:
    run_id: str
    status: str
    artifact_paths: list[Path]
    harness_log: Path
    api_log: Path
    wall_time_s: float
    input_tokens: int | None = None
    output_tokens: int | None = None
    error: str | None = None
    script_api_log: Path | None = None


class AgentHarness(Protocol):
    def run(self, spec: RunSpec) -> RunResult: ...

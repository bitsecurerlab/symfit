from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def prepare_public_workspace(task_dir: Path, destination: Path,
                             *, repo_root: Path,
                             interface_dir: Path | None = None) -> Path:
    """Copy only the public task and approved API docs into a fresh workspace."""
    task_dir = task_dir.resolve(strict=True)
    destination = destination.resolve()
    manifest_path = task_dir / "task.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("task manifest must be a regular file")
    manifest = json.loads(manifest_path.read_text())
    binary_name = manifest.get("binary")
    if not isinstance(binary_name, str) or Path(binary_name).name != binary_name:
        raise ValueError("task manifest binary must be a basename")
    binary = task_dir / binary_name
    if binary.is_symlink() or not binary.is_file() or _sha256(binary) != manifest.get("binary_sha256"):
        raise ValueError("task binary is missing or fails its public hash")
    destination.mkdir(parents=True, exist_ok=False)
    shutil.copy2(binary, destination / binary_name)
    shutil.copy2(task_dir / "task.json", destination / "task.json")
    (destination / "answer").mkdir()
    docs = destination / "docs"
    docs.mkdir()
    for source, name in (
        (repo_root / "dynamiq" / "skills" / "dynamiq-mcp" / "SKILL.md", "dynamiq-mcp.md"),
        (repo_root / "dynamiq" / "skills" / "dynamiq-scripting" / "SKILL.md", "dynamiq-scripting.md"),
    ):
        shutil.copy2(source, docs / name)
    refs_src = repo_root / "dynamiq" / "skills" / "dynamiq-mcp" / "references"
    if refs_src.is_dir():
        shutil.copytree(refs_src, docs / "references")
    selected_interface = (interface_dir or repo_root / "aci-evolution" / "interface" / "baseline").resolve(strict=True)
    if not selected_interface.is_dir():
        raise ValueError("interface bundle must be a directory")
    if any(path.is_symlink() for path in selected_interface.rglob("*")):
        raise ValueError("interface bundle must not contain symlinks")
    interface_target = destination / "interface"
    shutil.copytree(selected_interface, interface_target,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    # QEMU user mode requires the guest ELF to have an execute bit.
    (destination / binary_name).chmod(0o555)
    (destination / "task.json").chmod(0o444)
    for path in docs.rglob("*"):
        if path.is_file():
            path.chmod(0o444)
        elif path.is_dir():
            path.chmod(0o555)
    for path in interface_target.rglob("*"):
        if path.is_file():
            path.chmod(0o444)
        elif path.is_dir():
            path.chmod(0o555)
    interface_target.chmod(0o555)
    (destination / "README.md").write_text(
        "# Public binary task\n\n"
        "Read `task.json`, `interface/README.md`, and the files under `docs/`. The target is available "
        "as `./target.elf`. Use the Dynamiq MCP tools or its Python API. Write "
        "exactly the raw input bytes to `answer/input.bin`. Only this answer "
        "directory is the submission area.\n"
    )
    (destination / "README.md").chmod(0o444)
    return destination

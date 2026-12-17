from __future__ import annotations

import json
import shutil
from pathlib import Path


def prepare_optimizer_workspace(parent_interface: Path, briefing_path: Path,
                               destination: Path, *, optimizer_prompt: Path) -> Path:
    """Stage only an interface copy, selected development briefing, and prompt."""
    parent_interface = parent_interface.resolve(strict=True)
    briefing_path = briefing_path.resolve(strict=True)
    optimizer_prompt = optimizer_prompt.resolve(strict=True)
    destination = destination.resolve()
    if destination.exists():
        raise FileExistsError(destination)
    if any(path.is_symlink() for path in parent_interface.rglob("*")):
        raise ValueError("parent interface contains a symlink")
    briefing = json.loads(briefing_path.read_text())
    if not isinstance(briefing, dict) or briefing.get("schema_version") != 1:
        raise ValueError("optimizer briefing has an unsupported schema")
    destination.mkdir(parents=True)
    parent_copy = destination / "parent"
    candidate = destination / "candidate"
    shutil.copytree(parent_interface, parent_copy,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copytree(parent_interface, candidate,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copy2(briefing_path, destination / "development-briefing.json")
    shutil.copy2(optimizer_prompt, destination / "optimizer-prompt.md")
    for path in parent_copy.rglob("*"):
        if path.is_file():
            path.chmod(0o444)
        elif path.is_dir():
            path.chmod(0o555)
    parent_copy.chmod(0o555)
    return destination

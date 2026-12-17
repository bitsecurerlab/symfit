from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Callable


def configured_outer_sandbox(config: dict[str, Any] | None, *, base_dir: Path) -> Callable[[list[str]], list[str]] | None:
    """Load a hash-pinned argv wrapper from benchmark-run configuration."""
    if config is None:
        return None
    executable_value = config.get("executable")
    digest = config.get("sha256")
    args = config.get("args", [])
    if not isinstance(executable_value, str) or not executable_value:
        raise ValueError("outer_sandbox.executable must be a path")
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None:
        raise ValueError("outer_sandbox.sha256 must be a 64-character hexadecimal digest")
    digest = digest.lower()
    if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
        raise ValueError("outer_sandbox.args must be a list of strings")
    path = Path(executable_value)
    path = path if path.is_absolute() else base_dir / path
    path = path.resolve(strict=True)
    if not path.is_file() or not path.stat().st_mode & 0o111:
        raise ValueError("outer sandbox wrapper must be an executable regular file")

    def wrap(command: list[str]) -> list[str]:
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            raise ValueError("outer sandbox wrapper hash changed after configuration")
        return [str(path), *args, *command]

    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != digest:
        raise ValueError("outer sandbox wrapper hash does not match configuration")
    return wrap

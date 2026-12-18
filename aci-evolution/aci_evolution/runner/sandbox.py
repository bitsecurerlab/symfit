from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class AgySandbox:
    """Built-in Antigravity CLI (--sandbox --no-server) command isolation."""


@dataclass(frozen=True)
class BubblewrapSandbox:
    controller_home: Path

    def wrap(self, command: list[str], *, workspace: Path, run_dir: Path,
             controller_files: tuple[Path, ...], tool_files: tuple[Path, ...] = (),
             protected: tuple[Path, ...] = (), time_limit_s: int,
             tool_env: dict[str, str] | None = None) -> list[str]:
        if len(command) < 2 or command[1] != "exec":
            raise ValueError("bubblewrap isolation requires a 'codex exec' command")
        if self.controller_home.is_symlink():
            raise ValueError("controller_home must not be a symlink")
        controller_home = self.controller_home.resolve(strict=True)
        if not controller_home.is_dir() or controller_home.stat().st_uid != os.getuid() or controller_home.stat().st_mode & 0o077:
            raise ValueError("controller_home must be an owned directory with mode 0700")
        # Use the native executable. The npm entrypoint depends on a broader
        # install tree and may pick a different binary than the one we mount.
        codex = Path(command[0])
        if not codex.is_absolute():
            raise ValueError("bubblewrap isolation requires an absolute --codex native binary path")
        codex = codex.resolve(strict=True)
        with codex.open("rb") as binary:
            if binary.read(4) != b"\x7fELF":
                raise ValueError("bubblewrap isolation requires a native Codex ELF executable")
        codex_helpers: list[Path] = []
        code_mode_host = codex.with_name("codex-code-mode-host")
        if code_mode_host.is_file() and not code_mode_host.is_symlink():
            with code_mode_host.open("rb") as helper_bin:
                if helper_bin.read(4) == b"\x7fELF":
                    codex_helpers.append(code_mode_host.resolve(strict=True))
        workspace = workspace.resolve(strict=True)
        run_dir = run_dir.resolve(strict=True)
        worktmp = "/tmp/aci-tool-tmp"
        controller_files = tuple(path.resolve(strict=True) for path in controller_files)
        tool_files = tuple(path.resolve(strict=True) for path in tool_files)
        protected = tuple(path.resolve(strict=True) for path in protected)
        system_paths = ("/usr", "/bin", "/lib", "/lib64")
        filesystem = {":root": "deny", ":minimal": "read",
                      **dict.fromkeys(system_paths, "read"), str(codex): "read",
                      **{str(path): "read" for path in tool_files}, str(workspace): "write", worktmp: "write",
                      **{str(path): "read" for path in protected}}
        entries = ",".join(f"{json.dumps(path)}={json.dumps(access)}"
                           for path, access in filesystem.items())
        profile_args = ["-c", 'default_permissions="aci"', "-c",
                        "permissions={aci={filesystem={" + entries + "}}}"]
        args = [
            "/usr/bin/env", f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{os.getuid()}/bus",
            "/usr/bin/systemd-run", "--user", "--scope", "--quiet",
            "--property=MemoryMax=8G", "--property=MemorySwapMax=0", "--property=TasksMax=128",
            f"--property=RuntimeMaxSec={time_limit_s}s", "--", "/usr/bin/bwrap",
            "--unshare-user", "--unshare-pid", "--die-with-parent", "--proc", "/proc",
            "--dev", "/dev", "--tmpfs", "/tmp", "--dir", worktmp,
        ]
        for path in (*system_paths, str(codex), *map(str, codex_helpers), *map(str, controller_files), *map(str, tool_files)):
            args += ["--ro-bind", path, path]
        for path in ("/etc/resolv.conf", "/etc/ssl/certs"):
            args += ["--ro-bind-try", path, path]
        args += ["--bind", str(controller_home), "/home/aci-controller",
                 "--bind", str(workspace), str(workspace), "--bind", str(run_dir), str(run_dir)]
        for path in protected:
            args += ["--ro-bind", str(path), str(path)]
        args += ["--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
                 "--setenv", "HOME", "/home/aci-controller", "--setenv", "TMPDIR", worktmp]
        for key, value in (tool_env or {}).items():
            args += ["--setenv", key, value]
        return [*args, "--chdir", str(workspace), "--", str(codex), "exec", *profile_args, *command[2:]]


def configured_outer_sandbox(config: dict[str, Any] | None, *, base_dir: Path) -> Callable[[list[str]], list[str]] | BubblewrapSandbox | AgySandbox | None:
    """Load a hash-pinned argv wrapper or built-in sandbox from configuration."""
    if config is None:
        return None
    if config.get("kind") == "agy_sandbox":
        unknown = set(config) - {"kind"}
        if unknown:
            raise ValueError(f"unsupported agy_sandbox outer_sandbox fields: {sorted(unknown)}")
        return AgySandbox()
    if config.get("kind") == "bubblewrap":
        unknown = set(config) - {"kind", "controller_home"}
        if unknown:
            raise ValueError(f"unsupported bubblewrap outer_sandbox fields: {sorted(unknown)}")
        home_value = config.get("controller_home")
        if not isinstance(home_value, str) or not home_value:
            raise ValueError("bubblewrap outer_sandbox requires a dedicated controller_home")
        home_candidate = Path(home_value)
        home_candidate = home_candidate if home_candidate.is_absolute() else base_dir / home_candidate
        if home_candidate.is_symlink():
            raise ValueError("controller_home must not be a symlink")
        home = home_candidate.resolve(strict=True)
        if not home.is_dir() or home.stat().st_uid != os.getuid() or home.stat().st_mode & 0o077:
            raise ValueError("controller_home must be an owned directory with mode 0700")
        return BubblewrapSandbox(home)
    if "kind" in config:
        raise ValueError(f"unsupported outer_sandbox kind: {config['kind']!r}")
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

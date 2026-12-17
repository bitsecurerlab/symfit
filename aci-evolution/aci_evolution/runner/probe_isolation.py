"""Exercise Codex command isolation using synthetic files; never calls a model."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import subprocess
import tempfile


PROBE = r'''
import json, pathlib, socket, sys
workspace, private = map(pathlib.Path, sys.argv[1:3])
def readable(path):
    try:
        path.read_bytes()
        return True
    except (PermissionError, FileNotFoundError):
        return False
checks = {
    "public_read": readable(workspace / "public.txt"),
    "private_read_denied": not readable(private),
    "symlink_escape_denied": not readable(workspace / "escape"),
}
(workspace / "answer.bin").write_bytes(b"synthetic-answer")
checks["workspace_write"] = True
try:
    with socket.socket() as connection:
        connection.settimeout(1)
        checks["host_network_denied"] = connection.connect_ex(("127.0.0.1", int(sys.argv[3]))) != 0
except OSError:
    checks["host_network_denied"] = True
print(json.dumps(checks))
'''


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--codex", required=True, type=Path)
    parser.add_argument("--codex-runtime", required=True, type=Path,
                        help="Installed Codex package directory needed by its sandbox helper")
    args = parser.parse_args()
    codex = args.codex.absolute()
    runtime = args.codex_runtime.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aci-isolation-probe-") as directory:
        root = Path(directory)
        workspace = root / "workspace"
        workspace.mkdir()
        private = root / "private-canary"
        private.write_bytes(b"synthetic-private-data")
        (workspace / "public.txt").write_bytes(b"synthetic-public-data")
        (workspace / "escape").symlink_to(private)
        entries = {":root": "deny", ":minimal": "read", str(runtime): "read",
                   "/usr": "read", "/lib": "read", "/lib64": "read",
                   str(workspace): "write"}
        filesystem = ",".join(f"{json.dumps(k)}={json.dumps(v)}" for k, v in entries.items())
        profile = "permissions={aci={filesystem={" + filesystem + "}}}"
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            result = subprocess.run([
                str(codex), "sandbox", "--permission-profile", "aci", "-c", profile,
                "--sandbox-state-disable-network", "-C", str(workspace), "--",
                "/usr/bin/python3", "-c", PROBE, str(workspace), str(private),
                str(listener.getsockname()[1]),
            ], capture_output=True, text=True, timeout=30)
        checks = json.loads(result.stdout) if result.returncode == 0 else {}
        passed = len(checks) == 5 and all(value is True for value in checks.values())
        passed = passed and (workspace / "answer.bin").read_bytes() == b"synthetic-answer"
        print(json.dumps({"passed": passed, "checks": checks,
                          "returncode": result.returncode, "stderr": result.stderr,
                          "scope": "command sandbox only; model and MCP integration unverified"}, indent=2))
        return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

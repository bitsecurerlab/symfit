from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path
from typing import Any


MAX_VALIDATION_OUTPUT = 4 * 1024 * 1024


def validate_runtime_bundle(bundle: Path, *, repo_root: Path,
                            timeout_s: int = 45) -> dict[str, Any]:
    """Load the MCP extension and its focused tests in a private, network-off worker."""
    bundle = bundle.resolve(strict=True)
    repo_root = repo_root.resolve(strict=True)
    if not bundle.is_dir() or (bundle / "aci_interface").is_symlink():
        raise ValueError("runtime interface bundle is invalid")
    if shutil.which("bwrap") is None or not Path("/usr/bin/prlimit").is_file():
        raise RuntimeError("runtime candidate validation requires bubblewrap and prlimit")
    for path in bundle.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"candidate runtime bundle contains a symlink: {path.relative_to(bundle)}")

    dynamiq_src = (repo_root / "dynamiq" / "src").resolve(strict=True)
    adapter_src = (repo_root / "aci-evolution" / "aci_evolution" / "runner" / "mcp_adapter.py").resolve(strict=True)
    script = (
        "import importlib, json, pathlib, sys, unittest\n"
        "sys.path[:0] = ['/aci/adapter', '/aci/dynamiq/src', '/aci/interface']\n"
        "from mcp_adapter import InterfaceMcpServer\n"
        "server = InterfaceMcpServer()\n"
        "response = server.handle_request({'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}})\n"
        "tools = response.get('result', {}).get('tools')\n"
        "assert isinstance(tools, list), response\n"
        "names = [tool.get('name') for tool in tools]\n"
        "assert len(names) == len(set(names)), names\n"
        "print('ACI_TOOL_CATALOG=' + json.dumps({'count':len(names),'names':names}, sort_keys=True))\n"
        "tests = pathlib.Path('/aci/interface/tests')\n"
        "if tests.is_dir():\n"
        "    suite = unittest.defaultTestLoader.discover(str(tests), pattern='test*.py')\n"
        "    result = unittest.TextTestRunner(verbosity=1).run(suite)\n"
        "    assert result.wasSuccessful(), 'candidate interface tests failed'\n"
        "server.shutdown()\n"
    )
    args = [
        f"--cpu={timeout_s}:{timeout_s}",
        f"--as={4 * 1024**3}:{4 * 1024**3}",
        f"--fsize={MAX_VALIDATION_OUTPUT}:{MAX_VALIDATION_OUTPUT}",
        "--nofile=128:128", "--", "/usr/bin/bwrap",
        "--die-with-parent", "--unshare-user", "--unshare-net", "--unshare-pid", "--new-session",
        "--ro-bind", "/usr", "/usr", "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
        "--tmpfs", "/home", "--tmpfs", "/root",
        "--size", str(64 * 1024 * 1024), "--tmpfs", "/tmp",
        "--tmpfs", "/opt", "--tmpfs", "/mnt",
        "--tmpfs", "/media", "--tmpfs", "/run", "--tmpfs", "/srv", "--tmpfs", "/var",
        "--dir", "/var/tmp", "--dir", "/aci", "--dir", "/aci/adapter",
        "--dir", "/aci/dynamiq", "--dir", "/aci/interface",
        "--ro-bind", str(adapter_src), "/aci/adapter/mcp_adapter.py",
        "--ro-bind", str(dynamiq_src), "/aci/dynamiq/src",
        "--ro-bind", str(bundle), "/aci/interface",
        "--proc", "/proc", "--dev", "/dev", "--clearenv",
        "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "--setenv", "PYTHONPATH", "/aci/adapter:/aci/dynamiq/src:/aci/interface",
        "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        "/usr/bin/prlimit", "--nproc=32:32", "--", "python3", "-c", script,
    ]
    command = ["/usr/bin/prlimit", *args]
    with tempfile.TemporaryFile(mode="w+b") as output:
        process = subprocess.Popen(command, cwd="/", stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.STDOUT,
                                   start_new_session=True,
                                   env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                                   preexec_fn=_limit_validation_output)
        try:
            process.wait(timeout=timeout_s + 5)
        except subprocess.TimeoutExpired:
            _kill_group(process, signal.SIGTERM)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                _kill_group(process, signal.SIGKILL)
                process.wait()
            output.seek(0)
            raise TimeoutError(output.read(8192).decode("utf-8", "replace"))
        output.seek(0)
        text = output.read(MAX_VALIDATION_OUTPUT + 1).decode("utf-8", "replace")
    if process.returncode != 0:
        raise RuntimeError(f"isolated candidate validation failed ({process.returncode}): {text[-8192:]}")
    catalog_line = next((line for line in text.splitlines() if line.startswith("ACI_TOOL_CATALOG=")), None)
    if catalog_line is None:
        raise RuntimeError("candidate worker did not report its MCP catalog")
    catalog = json.loads(catalog_line.split("=", 1)[1])
    return {"status": "passed", "tool_count": catalog["count"],
            "tool_names": catalog["names"], "network_isolated": True,
            "worker_output_bytes": len(text.encode("utf-8"))}


def _limit_validation_output() -> None:
    import resource

    resource.setrlimit(resource.RLIMIT_FSIZE,
                       (MAX_VALIDATION_OUTPUT, MAX_VALIDATION_OUTPUT))


def _kill_group(process: subprocess.Popen[bytes], sig: signal.Signals) -> None:
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass

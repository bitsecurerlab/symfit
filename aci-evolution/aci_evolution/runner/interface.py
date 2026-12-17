from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def interface_hash(repo_root: Path, interface_dir: Path) -> str:
    """Hash base MCP schemas and the full selected versioned interface bundle."""
    source_root = str((repo_root / "dynamiq" / "src").resolve(strict=True))
    bundle = interface_dir.resolve(strict=True)
    if not bundle.is_dir():
        raise ValueError("interface bundle must be a directory")
    added = source_root not in sys.path
    if added:
        sys.path.insert(0, source_root)
    try:
        from dynamiq.mcp_server import InteractiveAnalysisMcpServer

        tools = [tool.to_mcp() for tool in InteractiveAnalysisMcpServer._build_tools()]
    finally:
        if added:
            sys.path.remove(source_root)
    digest = hashlib.sha256()
    canonical = json.dumps(tools, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest.update(canonical.encode("utf-8"))
    for path in sorted(bundle.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"interface bundle contains a symlink: {path.relative_to(bundle)}")
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        relative = path.relative_to(bundle).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        content = path.read_bytes()
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def mcp_interface_hash(repo_root: Path) -> str:
    """Compatibility helper for hashing the frozen baseline bundle."""
    baseline = repo_root / "aci-evolution" / "interface" / "baseline"
    return interface_hash(repo_root, baseline)

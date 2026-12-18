from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any


OPERATORS = {"compose", "abstract", "refine", "extract", "consolidate"}
MAX_CANDIDATE_BYTES = 2 * 1024 * 1024
_TASK_ID = re.compile(r"(?:case|hard)_[0-9]{4,}")


def validate_candidate(parent: Path, candidate: Path, *, expected_parent_hash: str,
                       actual_parent_hash: str) -> dict[str, Any]:
    """Check proposal metadata and candidate-tree scope before isolated validation."""
    parent = parent.resolve(strict=True)
    candidate = candidate.resolve(strict=True)
    if parent == candidate or parent in candidate.parents or candidate in parent.parents:
        raise ValueError("parent and candidate interface trees must be separate")
    if expected_parent_hash != actual_parent_hash:
        raise ValueError("proposal parent interface hash does not match incumbent")
    parent_files = _snapshot(parent)
    candidate_files = _snapshot(candidate)
    changed = sorted(path for path in parent_files.keys() | candidate_files.keys()
                     if path != "proposal.json"
                     and parent_files.get(path) != candidate_files.get(path))
    if not changed:
        raise ValueError("candidate interface contains no changes")
    for relative in changed:
        if not (relative.startswith("aci_interface/") or relative == "README.md"
                or relative.startswith("tests/")):
            raise ValueError(f"candidate changed a protected path: {relative}")
        content = candidate_files.get(relative, b"")
        if _TASK_ID.search(content.decode("utf-8", "ignore")):
            raise ValueError(f"candidate contains a task-specific ID: {relative}")
        if relative.endswith(".py") and relative.startswith("aci_interface/"):
            _validate_python_source(relative, content)

    package_files = {path: content for path, content in candidate_files.items()
                     if path.startswith("aci_interface/") and path.endswith(".py")}
    if "aci_interface/__init__.py" not in package_files:
        raise ValueError("candidate must include aci_interface/__init__.py")
    _validate_python_source("aci_interface/__init__.py",
                            package_files["aci_interface/__init__.py"],
                            require_plugin_contract=True)
    for relative, content in package_files.items():
        _validate_python_source(relative, content)

    proposal_path = candidate / "proposal.json"
    if proposal_path.is_symlink() or not proposal_path.is_file():
        raise ValueError("candidate must include a regular proposal.json")
    proposal = json.loads(proposal_path.read_text())
    _validate_proposal(proposal, changed, expected_parent_hash)
    return {"parent_interface_hash": expected_parent_hash,
            "changed_files": changed,
            "proposal": proposal}


def materialize_runtime_bundle(candidate: Path, destination: Path) -> Path:
    """Copy only runtime interface files, leaving proposal and tests out of solver view."""
    candidate = candidate.resolve(strict=True)
    destination = destination.resolve()
    if destination.exists():
        raise FileExistsError(destination)
    source_package = candidate / "aci_interface"
    if not source_package.is_dir() or source_package.is_symlink():
        raise ValueError("candidate runtime package is missing")
    if any(path.is_symlink() for path in candidate.rglob("*")):
        raise ValueError("candidate tree contains a symlink")
    destination.mkdir(parents=True)
    shutil.copytree(source_package, destination / "aci_interface",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    readme = candidate / "README.md"
    if readme.is_file():
        shutil.copy2(readme, destination / "README.md")
    return destination


def _snapshot(root: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    total = 0
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"candidate tree contains a symlink: {path.relative_to(root)}")
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        relative = path.relative_to(root).as_posix()
        content = path.read_bytes()
        total += len(content)
        if total > MAX_CANDIDATE_BYTES:
            raise ValueError("candidate interface exceeds its size limit")
        files[relative] = content
    return files


def _validate_proposal(proposal: Any, changed: list[str], parent_hash: str) -> None:
    if not isinstance(proposal, dict):
        raise ValueError("proposal.json must contain an object")
    required = {"parent_interface_hash", "hypothesis", "operator", "evidence",
                "modified_files", "expected_effect", "risks", "tests"}
    if set(proposal) != required:
        raise ValueError(f"proposal fields must be exactly: {sorted(required)}")
    if proposal["parent_interface_hash"] != parent_hash:
        raise ValueError("proposal names a different parent interface")
    if proposal["operator"] not in OPERATORS:
        raise ValueError("proposal operator is not recognized")
    for key in ("hypothesis", "expected_effect"):
        if not isinstance(proposal[key], str) or not proposal[key].strip():
            raise ValueError(f"proposal {key} must be a non-empty string")
    for key in ("evidence", "modified_files", "risks", "tests"):
        if not isinstance(proposal[key], list) or any(not isinstance(item, str) for item in proposal[key]):
            raise ValueError(f"proposal {key} must be a list of strings")
    declared = sorted(path for path in proposal["modified_files"] if path != "proposal.json")
    if declared != changed:
        raise ValueError("proposal modified_files does not match the actual candidate diff")


def _validate_python_source(relative: str, content: bytes,
                            *, require_plugin_contract: bool = False) -> None:
    import ast

    try:
        tree = ast.parse(content.decode("utf-8"), filename=relative)
    except (UnicodeDecodeError, SyntaxError) as exc:
        raise ValueError(f"candidate Python file does not parse: {relative}") from exc
    if require_plugin_contract:
        functions = {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        if not {"mcp_tools", "call_tool"}.issubset(functions):
            raise ValueError("candidate MCP package must define mcp_tools and call_tool")
    forbidden_modules = {"os", "sys", "subprocess", "socket", "urllib", "requests",
                         "http", "pathlib", "ctypes", "multiprocessing", "shutil"}
    forbidden_calls = {"eval", "exec", "compile", "__import__", "open", "breakpoint"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = {alias.name.split(".", 1)[0] for alias in node.names}
            if modules & forbidden_modules:
                raise ValueError(f"candidate imports a restricted module in {relative}")
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".", 1)[0] in forbidden_modules:
                raise ValueError(f"candidate imports a restricted module in {relative}")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in forbidden_calls:
                raise ValueError(f"candidate calls a restricted builtin in {relative}")

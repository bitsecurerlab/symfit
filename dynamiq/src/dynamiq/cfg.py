"""Persistent per-binary CFG built with Rizin and enriched with runtime icall/ijmp edges."""

from __future__ import annotations

import bisect
import hashlib
import heapq
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

_CFG_SCHEMA_VERSION = 1
_BRANCH_HISTORY_SCHEMA_VERSION = 1
_MAX_PERSISTED_BRANCHES = 65536
_MAX_PERSISTED_CORPUS = 32
_FN_HOP_SCALE = 1000
_MEM_CFG_CACHE: dict[tuple[str, int, int], "PersistentBinaryCFG"] = {}
_DIST_CACHE: dict[tuple[str, int, tuple[int, ...]], tuple[list[int], dict[int, int], int, dict[tuple[int, bool], int]]] = {}


def _safe_home_dir() -> Path | None:
    try:
        return Path.home()
    except (RuntimeError, OSError):
        return None


def find_rizin_binary() -> str | None:
    """Locate the Rizin executable (env override, PATH, venv sibling, or ~/.local/bin)."""
    env_path = os.environ.get("DYNAMIQ_RIZIN_PATH")
    if env_path and os.path.isfile(env_path) and os.access(env_path, os.X_OK):
        return env_path
    found = shutil.which("rizin")
    if found:
        return found
    venv_sibling = Path(sys.executable).resolve().parent / "rizin"
    if venv_sibling.is_file() and os.access(venv_sibling, os.X_OK):
        return str(venv_sibling)
    home = _safe_home_dir()
    if home is not None:
        local_bin = home / ".local" / "bin" / "rizin"
        if local_bin.is_file() and os.access(local_bin, os.X_OK):
            return str(local_bin)
    return None


def _resolve_cache_dir() -> Path:
    env_dir = os.environ.get("DYNAMIQ_CFG_CACHE_DIR")
    candidates: list[Path] = []
    if env_dir and env_dir.strip():
        candidates.append(Path(env_dir.strip()))
    home = _safe_home_dir()
    if home is not None:
        candidates.append(home / ".cache" / "dynamiq" / "cfg")
    candidates.append(Path(tempfile.gettempdir()) / "dynamiq-cfg-cache")
    for cand in candidates:
        try:
            cand.mkdir(parents=True, exist_ok=True)
            probe = cand / ".write_probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return cand
        except OSError:
            continue
    return Path(tempfile.gettempdir())


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_int_addr(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            return int(s, 0)
        except ValueError:
            return None
    return None


def _run_rizin_json(
    rizin_bin: str,
    binary_path: str,
    commands: str,
    *,
    timeout: float = 20.0,
) -> Any:
    proc = subprocess.run(
        [
            rizin_bin,
            "-q",
            "-e",
            "scr.color=0",
            "-e",
            "analysis.jmptbl=true",
            "-c",
            commands,
            binary_path,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        errors="ignore",
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    raw = proc.stdout.strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _run_rizin_multi_json(
    rizin_bin: str,
    binary_path: str,
    init_cmd: str,
    per_item_cmds: list[str],
    *,
    timeout: float = 25.0,
) -> list[Any]:
    """Run multiple JSON-emitting Rizin commands in one process separated by sentinel lines."""
    if not per_item_cmds:
        return []
    sentinel = "===DYNAMIQ_RZ_SEP==="
    parts: list[str] = [init_cmd] if init_cmd else []
    for cmd in per_item_cmds:
        parts.append(f"echo {sentinel}")
        parts.append(cmd)
    full_cmd = "; ".join(parts)
    proc = subprocess.run(
        [
            rizin_bin,
            "-q",
            "-e",
            "scr.color=0",
            "-e",
            "analysis.jmptbl=true",
            "-c",
            full_cmd,
            binary_path,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        errors="ignore",
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        return [None] * len(per_item_cmds)
    chunks = proc.stdout.split(sentinel)
    # chunks[0] is pre-first-sentinel output (from init_cmd).
    results: list[Any] = []
    for chunk in chunks[1 : 1 + len(per_item_cmds)]:
        text = chunk.strip()
        if not text:
            results.append(None)
            continue
        try:
            results.append(json.loads(text))
        except json.JSONDecodeError:
            results.append(None)
    while len(results) < len(per_item_cmds):
        results.append(None)
    return results


def _compact_block(raw_bb: dict[str, Any]) -> dict[str, Any] | None:
    addr = _parse_int_addr(raw_bb.get("addr"))
    size = _parse_int_addr(raw_bb.get("size"))
    if addr is None or size is None or size <= 0:
        return None
    entry: dict[str, Any] = {
        "addr": addr,
        "size": size,
    }
    opaddr = _parse_int_addr(raw_bb.get("opaddr"))
    if opaddr is not None:
        entry["opaddr"] = opaddr
    jump = _parse_int_addr(raw_bb.get("jump"))
    if jump is not None:
        entry["jump"] = jump
    fail = _parse_int_addr(raw_bb.get("fail"))
    if fail is not None:
        entry["fail"] = fail
    sw = raw_bb.get("switch_op")
    if isinstance(sw, dict):
        raw_cases = sw.get("cases")
        if isinstance(raw_cases, list) and raw_cases:
            targets = sorted(
                {
                    t
                    for c in raw_cases
                    if isinstance(c, dict)
                    for t in [_parse_int_addr(c.get("jump"))]
                    if t is not None
                }
            )
            if targets:
                entry["cases"] = targets
    return entry


def _compact_function(raw_fn: dict[str, Any]) -> dict[str, Any] | None:
    offset = _parse_int_addr(raw_fn.get("offset"))
    if offset is None:
        return None
    size = _parse_int_addr(raw_fn.get("size")) or 0
    callrefs: list[dict[str, Any]] = []
    seen_refs: set[tuple[int, int]] = set()
    for ref in raw_fn.get("callrefs") or ():
        if not isinstance(ref, dict):
            continue
        src = _parse_int_addr(ref.get("from"))
        dst = _parse_int_addr(ref.get("to"))
        if src is None or dst is None:
            continue
        key = (src, dst)
        if key in seen_refs:
            continue
        seen_refs.add(key)
        callrefs.append({"from": src, "to": dst, "type": str(ref.get("type", "CALL"))})
    codexrefs: list[dict[str, Any]] = []
    seen_xrefs: set[tuple[int, int]] = set()
    for ref in raw_fn.get("codexrefs") or ():
        if not isinstance(ref, dict):
            continue
        src = _parse_int_addr(ref.get("from"))
        dst = _parse_int_addr(ref.get("to"))
        if src is None or dst is None:
            continue
        key = (src, dst)
        if key in seen_xrefs:
            continue
        seen_xrefs.add(key)
        codexrefs.append({"from": src, "to": dst, "type": str(ref.get("type", "CALL"))})
    return {
        "offset": offset,
        "size": size,
        "name": str(raw_fn.get("name", "")),
        "callrefs": callrefs,
        "codexrefs": codexrefs,
    }


class PersistentBinaryCFG:
    """Rizin-built static CFG enriched with SymFit dynamic icall/ijmp edges and persisted on disk."""

    def __init__(
        self,
        *,
        binary_path: str,
        binary_sha256: str,
        cache_path: Path,
        rizin_bin: str | None,
        code_min: int = 0,
        code_max: int = 0,
        functions: dict[int, dict[str, Any]] | None = None,
        blocks: dict[int, list[dict[str, Any]]] | None = None,
        indirect_edges: set[tuple[int, int, str]] | None = None,
    ) -> None:
        self.binary_path = binary_path
        self.binary_sha256 = binary_sha256
        self.cache_path = cache_path
        self.rizin_bin = rizin_bin
        self.code_min = code_min
        self.code_max = code_max
        self.functions: dict[int, dict[str, Any]] = functions or {}
        self.blocks: dict[int, list[dict[str, Any]]] = blocks or {}
        self.indirect_edges: set[tuple[int, int, str]] = indirect_edges or set()
        self.revision = 0
        self._fn_list_sorted: list[int] = sorted(self.functions.keys())

    def _refresh_fn_list(self) -> None:
        self._fn_list_sorted = sorted(self.functions.keys())

    def _in_code_image(self, addr: int) -> bool:
        if self.code_min > 0 and self.code_max > self.code_min:
            return self.code_min <= addr < self.code_max
        return 0 < addr < 0x100000000

    def enclosing_function(self, pc: int) -> int | None:
        if pc in self.functions:
            return pc
        for fn_start, bbs in self.blocks.items():
            for bb in bbs:
                if bb["addr"] <= pc < bb["addr"] + bb["size"]:
                    return fn_start
        if not self._fn_list_sorted:
            return None
        idx = bisect.bisect_right(self._fn_list_sorted, pc) - 1
        if idx < 0:
            return None
        fn_start = self._fn_list_sorted[idx]
        if pc - fn_start > 0x40000:
            return None
        return fn_start

    def save(self) -> None:
        payload = {
            "schema_version": _CFG_SCHEMA_VERSION,
            "binary_sha256": self.binary_sha256,
            "binary_name": os.path.basename(self.binary_path),
            "code_min": self.code_min,
            "code_max": self.code_max,
            "functions": {str(k): v for k, v in sorted(self.functions.items())},
            "blocks": {str(k): v for k, v in sorted(self.blocks.items())},
            "indirect_edges": [
                {"from": src, "to": dst, "kind": kind}
                for src, dst, kind in sorted(self.indirect_edges)
            ],
        }
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{self.binary_sha256[:12]}.",
                suffix=".tmp",
                dir=str(self.cache_path.parent),
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(payload, stream, separators=(",", ":"))
                os.replace(tmp_name, self.cache_path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        except OSError:
            pass

    @classmethod
    def load_or_build(
        cls,
        binary_path: str,
        *,
        cwd: str | None = None,
        cache_dir: Path | None = None,
    ) -> "PersistentBinaryCFG | None":
        resolved = binary_path
        if not os.path.isabs(resolved) and cwd:
            resolved = os.path.join(cwd, resolved)
        if not os.path.isfile(resolved):
            return None
        real = os.path.realpath(resolved)
        try:
            st = os.stat(real)
        except OSError:
            return None
        mem_key = (real, st.st_mtime_ns, st.st_size)
        cached = _MEM_CFG_CACHE.get(mem_key)
        if cached is not None:
            return cached

        sha = _sha256_file(real)
        cdir = cache_dir if cache_dir is not None else _resolve_cache_dir()
        cache_path = cdir / f"{sha}.json"
        rizin_bin = find_rizin_binary()

        # Try loading persistent CFG from disk first.
        if cache_path.is_file():
            try:
                data = json.loads(cache_path.read_text(encoding="utf-8"))
                if (
                    isinstance(data, dict)
                    and data.get("schema_version") == _CFG_SCHEMA_VERSION
                    and data.get("binary_sha256") == sha
                ):
                    functions = {
                        int(k): v
                        for k, v in (data.get("functions") or {}).items()
                        if isinstance(v, dict)
                    }
                    blocks = {
                        int(k): v
                        for k, v in (data.get("blocks") or {}).items()
                        if isinstance(v, list)
                    }
                    indirect_edges: set[tuple[int, int, str]] = set()
                    for item in data.get("indirect_edges") or ():
                        if isinstance(item, dict):
                            src = _parse_int_addr(item.get("from"))
                            dst = _parse_int_addr(item.get("to"))
                            kind = str(item.get("kind", "icall"))
                            if src is not None and dst is not None:
                                indirect_edges.add((src, dst, kind))
                    cfg = cls(
                        binary_path=real,
                        binary_sha256=sha,
                        cache_path=cache_path,
                        rizin_bin=rizin_bin,
                        code_min=int(data.get("code_min", 0) or 0),
                        code_max=int(data.get("code_max", 0) or 0),
                        functions=functions,
                        blocks=blocks,
                        indirect_edges=indirect_edges,
                    )
                    _MEM_CFG_CACHE[mem_key] = cfg
                    return cfg
            except Exception:
                pass

        if rizin_bin is None:
            return None

        # Build initial static function table + executable section bounds via Rizin.
        results = _run_rizin_multi_json(
            rizin_bin,
            real,
            "aa; aac",
            ["iSj", "aflj"],
            timeout=25.0,
        )
        raw_sections, raw_funcs = results[0], results[1]
        code_min = 0
        code_max = 0
        if isinstance(raw_sections, list):
            exec_starts: list[int] = []
            exec_ends: list[int] = []
            for sec in raw_sections:
                if not isinstance(sec, dict):
                    continue
                perm = str(sec.get("perm", ""))
                vaddr = _parse_int_addr(sec.get("vaddr"))
                vsize = _parse_int_addr(sec.get("vsize")) or _parse_int_addr(sec.get("size")) or 0
                if "x" in perm and vaddr and vsize > 0:
                    exec_starts.append(vaddr)
                    exec_ends.append(vaddr + vsize)
            if exec_starts:
                code_min = min(exec_starts)
                code_max = max(exec_ends)

        functions: dict[int, dict[str, Any]] = {}
        if isinstance(raw_funcs, list):
            for rf in raw_funcs:
                if isinstance(rf, dict):
                    comp = _compact_function(rf)
                    if comp is not None:
                        functions[comp["offset"]] = comp

        cfg = cls(
            binary_path=real,
            binary_sha256=sha,
            cache_path=cache_path,
            rizin_bin=rizin_bin,
            code_min=code_min,
            code_max=code_max,
            functions=functions,
            blocks={},
            indirect_edges=set(),
        )
        cfg.save()
        if len(_MEM_CFG_CACHE) >= 32:
            _MEM_CFG_CACHE.pop(next(iter(_MEM_CFG_CACHE)))
        _MEM_CFG_CACHE[mem_key] = cfg
        return cfg

    def _ensure_functions_analyzed(self, addrs: set[int], *, exact_entries: bool = False) -> bool:
        """Ask Rizin to analyze any in-image function addresses not yet present in self.functions."""
        if not addrs or self.rizin_bin is None:
            return False
        missing: list[int] = []
        for addr in sorted(addrs):
            if not self._in_code_image(addr):
                continue
            if addr in self.functions:
                continue
            if not exact_entries:
                covered = False
                for bbs in self.blocks.values():
                    if any(bb["addr"] <= addr < bb["addr"] + bb["size"] for bb in bbs):
                        covered = True
                        break
                if covered:
                    continue
            missing.append(addr)
        if not missing:
            return False

        # Cap batch size so huge dynamic runs stay fast.
        missing = missing[:64]
        af_cmds = "; ".join(f"af @ {hex(a)}" for a in missing)
        per_cmds = ["aflj"] + [f"afbj @ {hex(a)}" for a in missing]
        results = _run_rizin_multi_json(
            self.rizin_bin,
            self.binary_path,
            f"aa; aac; {af_cmds}",
            per_cmds,
            timeout=25.0,
        )
        changed = False
        raw_funcs = results[0]
        if isinstance(raw_funcs, list):
            for rf in raw_funcs:
                if isinstance(rf, dict):
                    comp = _compact_function(rf)
                    if comp is not None and comp["offset"] not in self.functions:
                        self.functions[comp["offset"]] = comp
                        changed = True
        for addr, raw_bbs in zip(missing, results[1:]):
            if isinstance(raw_bbs, list) and raw_bbs:
                bbs = [b for item in raw_bbs if isinstance(item, dict) for b in [_compact_block(item)] if b is not None]
                if bbs:
                    fn_entry = self.enclosing_function(addr) or min(b["addr"] for b in bbs)
                    if fn_entry not in self.functions:
                        max_end = max(b["addr"] + b["size"] for b in bbs)
                        self.functions[fn_entry] = {
                            "offset": fn_entry,
                            "size": max_end - fn_entry,
                            "name": f"fcn.{fn_entry:08x}",
                            "callrefs": [],
                        }
                        changed = True
                    if fn_entry not in self.blocks:
                        self.blocks[fn_entry] = bbs
                        changed = True
        if changed:
            self._refresh_fn_list()
            self.revision += 1
        return changed

    def _ensure_blocks_loaded(self, fn_addrs: set[int]) -> bool:
        """Fetch basic blocks (`afbj`) from Rizin for reachable functions not yet cached."""
        if self.rizin_bin is None:
            return False
        missing = sorted(fn for fn in fn_addrs if fn not in self.blocks and fn in self.functions)
        if not missing:
            return False
        # Cap to 512 functions per batch to keep latency bounded on multi-MB binaries.
        missing = missing[:512]
        per_cmds = [f"afbj @ {hex(fn)}" for fn in missing]
        results = _run_rizin_multi_json(
            self.rizin_bin,
            self.binary_path,
            "aa; aac",
            per_cmds,
            timeout=25.0,
        )
        changed = False
        for fn, raw_bbs in zip(missing, results):
            if isinstance(raw_bbs, list):
                bbs = [
                    b
                    for item in raw_bbs
                    if isinstance(item, dict)
                    for b in [_compact_block(item)]
                    if b is not None
                ]
                self.blocks[fn] = bbs
                changed = True
            else:
                self.blocks[fn] = []
                changed = True
        if changed:
            self.revision += 1
        return changed

    def merge_indirect_edges(self, raw_edges: list[dict[str, Any]]) -> int:
        """Merge runtime SymFit icall/ijmp edges into the persistent CFG. Returns # of new edges."""
        if not raw_edges:
            return 0
        new_edges: set[tuple[int, int, str]] = set()
        new_targets: set[int] = set()
        for item in raw_edges:
            if not isinstance(item, dict):
                continue
            src = _parse_int_addr(item.get("from"))
            dst = _parse_int_addr(item.get("to"))
            if src is None or dst is None:
                continue
            # Keep edges where at least the target (or both endpoints) live in the main image.
            if not self._in_code_image(dst):
                continue
            if not self._in_code_image(src):
                # External callback into app (e.g. libexpat -> start_cb): still discover dst function.
                new_targets.add(dst)
                continue
            kind = "icall" if str(item.get("kind", "icall")) == "icall" else "ijmp"
            edge = (src, dst, kind)
            if edge not in self.indirect_edges and edge not in new_edges:
                new_edges.add(edge)
                if kind == "icall":
                    new_targets.add(dst)

        changed = False
        if new_targets:
            changed |= self._ensure_functions_analyzed(new_targets, exact_entries=True)
        if new_edges:
            self.indirect_edges.update(new_edges)
            self.revision += 1
            changed = True
        if changed:
            self.save()
        return len(new_edges)

    def compute_distance_map(
        self,
        goal_addrs: set[int],
    ) -> tuple[list[int], dict[int, int], int, dict[tuple[int, bool], int]]:
        """Compute inter-procedural + intra-function CFG distances using Rizin + dynamic icall edges."""
        if not goal_addrs:
            return [], {}, 0, {}
        cache_key = (self.binary_sha256, self.revision, tuple(sorted(goal_addrs)))
        cached = _DIST_CACHE.get(cache_key)
        if cached is not None:
            return cached

        # Make sure all goal addresses belong to analyzed functions.
        changed = self._ensure_functions_analyzed(set(goal_addrs))

        # 1. Build reverse inter-procedural call graph from static callrefs/codexrefs + dynamic indirect edges.
        rev_cg: dict[int, set[int]] = defaultdict(set)
        fn_callsites: dict[int, list[tuple[int, int]]] = defaultdict(list)
        for fn_start, fn_meta in self.functions.items():
            for ref in fn_meta.get("callrefs") or ():
                src = _parse_int_addr(ref.get("from"))
                dst = _parse_int_addr(ref.get("to"))
                if dst is None:
                    continue
                dst_fn = self.enclosing_function(dst)
                if dst_fn is not None and dst_fn != fn_start:
                    rev_cg[dst_fn].add(fn_start)
                    if src is not None:
                        fn_callsites[fn_start].append((src, dst_fn))
            for ref in fn_meta.get("codexrefs") or ():
                src = _parse_int_addr(ref.get("from"))
                if src is None:
                    continue
                src_fn = self.enclosing_function(src)
                if src_fn is not None and src_fn != fn_start:
                    rev_cg[fn_start].add(src_fn)
                    fn_callsites[src_fn].append((src, fn_start))
        for src, dst, _kind in self.indirect_edges:
            src_fn = self.enclosing_function(src)
            dst_fn = self.enclosing_function(dst)
            if src_fn is not None and dst_fn is not None and src_fn != dst_fn:
                rev_cg[dst_fn].add(src_fn)
        # Also include cross-function tail-jumps / GCC cold-split jumps from cached basic blocks.
        for fn_start, bbs in self.blocks.items():
            for bb in bbs:
                for dst in (bb.get("jump"), bb.get("fail"), *(bb.get("cases") or ())):
                    if dst is None:
                        continue
                    dst_fn = self.enclosing_function(dst)
                    if dst_fn is not None and dst_fn != fn_start:
                        rev_cg[dst_fn].add(fn_start)

        dist: dict[int, int] = {}
        q: deque[int] = deque()
        for g in goal_addrs:
            gf = self.enclosing_function(g)
            if gf is not None and gf not in dist:
                dist[gf] = 0
                q.append(gf)
        while q:
            u = q.popleft()
            d = dist[u]
            for pred in rev_cg.get(u, ()):
                if pred not in dist:
                    dist[pred] = d + 1
                    q.append(pred)

        # 2. Ensure basic blocks are loaded from Rizin for every reachable function.
        changed |= self._ensure_blocks_loaded(set(dist.keys()))
        if changed:
            self.save()

        # Index dynamic indirect edges per enclosing function for fast intra-function lookup.
        fn_indirect_edges: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
        for src, dst, kind in self.indirect_edges:
            src_fn = self.enclosing_function(src)
            if src_fn is not None and src_fn in dist:
                fn_indirect_edges[src_fn].append((src, dst, kind))

        # 3. Intra-function reverse Dijkstra on basic blocks (includes Rizin switch tables + dynamic icalls).
        edge_dist: dict[tuple[int, bool], int] = {}
        for efn in dist:
            bbs = self.blocks.get(efn)
            if not bbs:
                continue
            bb_by_addr: dict[int, int] = {bb["addr"]: i for i, bb in enumerate(bbs)}
            n = len(bbs)
            rev_intra: list[list[tuple[int, int]]] = [[] for _ in range(n)]
            bb_dist: dict[int, int] = {}
            pq: list[tuple[int, int]] = []

            def _seed_bb(bb_idx: int, val: int) -> None:
                prev = bb_dist.get(bb_idx)
                if prev is None or val < prev:
                    bb_dist[bb_idx] = val
                    heapq.heappush(pq, (val, bb_idx))

            def _find_bb_covering(pc: int) -> int | None:
                for idx_i, blk in enumerate(bbs):
                    if blk["addr"] <= pc < blk["addr"] + blk["size"]:
                        return idx_i
                return None

            # Seed BBs containing explicit goals.
            for g in goal_addrs:
                g_bb = _find_bb_covering(g)
                if g_bb is not None:
                    _seed_bb(g_bb, 0)

            # Seed BBs containing static calls (from callrefs & codexrefs) to closer functions.
            for src, callee_fn in fn_callsites.get(efn, ()):
                if callee_fn in dist and callee_fn != efn:
                    c_bb = _find_bb_covering(src)
                    if c_bb is not None:
                        _seed_bb(c_bb, dist[callee_fn] * _FN_HOP_SCALE)

            # Seed BBs containing dynamic icall / ijmp edges!
            for src, dst, _kind in fn_indirect_edges.get(efn, ()):
                c_bb = _find_bb_covering(src)
                if c_bb is None:
                    continue
                if dst in bb_by_addr:
                    rev_intra[bb_by_addr[dst]].append((c_bb, 1))
                else:
                    callee_fn = self.enclosing_function(dst)
                    if callee_fn is not None and callee_fn in dist and callee_fn != efn:
                        _seed_bb(c_bb, dist[callee_fn] * _FN_HOP_SCALE)

            # Add intra-function control-flow edges (jump, fail, switch jump table cases).
            for i, bb in enumerate(bbs):
                jmp_dst = bb.get("jump")
                fail_dst = bb.get("fail")
                cases = bb.get("cases") or ()
                is_cond = jmp_dst is not None and fail_dst is not None
                edge_w = 1 if is_cond else 0

                if jmp_dst is not None:
                    if jmp_dst in bb_by_addr:
                        rev_intra[bb_by_addr[jmp_dst]].append((i, edge_w))
                    else:
                        cf = self.enclosing_function(jmp_dst)
                        if cf is not None and cf in dist and cf != efn:
                            _seed_bb(i, dist[cf] * _FN_HOP_SCALE + edge_w)
                if fail_dst is not None:
                    if fail_dst in bb_by_addr:
                        rev_intra[bb_by_addr[fail_dst]].append((i, edge_w))
                for case_dst in cases:
                    if case_dst in bb_by_addr:
                        rev_intra[bb_by_addr[case_dst]].append((i, 1))
                    else:
                        cf = self.enclosing_function(case_dst)
                        if cf is not None and cf in dist and cf != efn:
                            _seed_bb(i, dist[cf] * _FN_HOP_SCALE + 1)

            while pq:
                d_cur, v = heapq.heappop(pq)
                if d_cur != bb_dist.get(v):
                    continue
                for u, w in rev_intra[v]:
                    nd = d_cur + w
                    if w > 0 and (nd // _FN_HOP_SCALE) != (d_cur // _FN_HOP_SCALE):
                        nd = d_cur
                    prev_u = bb_dist.get(u)
                    if prev_u is None or nd < prev_u:
                        bb_dist[u] = nd
                        heapq.heappush(pq, (nd, u))

            for bb in bbs:
                jmp_dst = bb.get("jump")
                fail_dst = bb.get("fail")
                opaddr = bb.get("opaddr")
                if jmp_dst is None or fail_dst is None or opaddr is None:
                    continue
                td: int | None = None
                if jmp_dst in bb_by_addr:
                    td = bb_dist.get(bb_by_addr[jmp_dst])
                else:
                    cf = self.enclosing_function(jmp_dst)
                    if cf is not None and cf in dist and cf != efn:
                        td = dist[cf] * _FN_HOP_SCALE
                fd: int | None = bb_dist.get(bb_by_addr[fail_dst]) if fail_dst in bb_by_addr else None
                if td is not None:
                    edge_dist[(opaddr, True)] = td
                if fd is not None:
                    edge_dist[(opaddr, False)] = fd

        max_dist = max(dist.values()) if dist else 0
        result = (list(self._fn_list_sorted), dist, max_dist, edge_dist)
        if len(_DIST_CACHE) >= 32:
            _DIST_CACHE.pop(next(iter(_DIST_CACHE)))
        _DIST_CACHE[cache_key] = result
        return result


def hash_path_branch(
    prefix: tuple[tuple[str, bool], ...],
    pc: str,
    taken: bool,
) -> str:
    """Return a deterministic 128-bit digest for a full symbolic branch trace."""
    h = hashlib.blake2b(digest_size=16)
    for p_pc, p_taken in prefix:
        h.update(p_pc.encode("ascii", errors="ignore"))
        h.update(b":1;" if p_taken else b":0;")
    h.update(b"|")
    h.update(pc.encode("ascii", errors="ignore"))
    h.update(b":1" if taken else b":0")
    return h.hexdigest()


def _encode_ctx_key(ctx_tuple: tuple[str, bool, str]) -> str:
    pc, taken, ctx = ctx_tuple
    return f"{pc}|{'1' if taken else '0'}|{ctx}"


def _decode_ctx_key(raw: str) -> tuple[str, bool, str] | None:
    parts = raw.split("|")
    if len(parts) != 3:
        return None
    return (parts[0], parts[1] == "1", parts[2])


class PersistentBranchHistory:
    """Per-binary persistent branch coverage & flip history stored alongside the CFG."""

    def __init__(
        self,
        *,
        binary_path: str,
        binary_sha256: str,
        cache_path: Path,
        seen_edges: set[tuple[str, bool]] | None = None,
        seen_ctx_edges: set[tuple[str, bool, str]] | None = None,
        seen_path_hashes: set[str] | None = None,
        ctx_flip_counts: dict[tuple[str, bool, str], int] | None = None,
        path_flip_counts: dict[str, int] | None = None,
        corpus_hex: list[str] | None = None,
    ) -> None:
        self.binary_path = binary_path
        self.binary_sha256 = binary_sha256
        self.cache_path = cache_path
        self.seen_edges: set[tuple[str, bool]] = seen_edges or set()
        self.seen_ctx_edges: set[tuple[str, bool, str]] = seen_ctx_edges or set()
        self.seen_path_hashes: set[str] = seen_path_hashes or set()
        self.ctx_flip_counts: dict[tuple[str, bool, str], int] = ctx_flip_counts or {}
        self.path_flip_counts: dict[str, int] = path_flip_counts or {}
        self.corpus_hex: list[str] = corpus_hex or []

    @classmethod
    def load_or_create(
        cls,
        binary_path: str,
        *,
        cwd: str | None = None,
        cfg: PersistentBinaryCFG | None = None,
        cache_dir: Path | None = None,
    ) -> "PersistentBranchHistory | None":
        if cfg is not None:
            real = cfg.binary_path
            sha = cfg.binary_sha256
            base_dir = cache_dir if cache_dir is not None else cfg.cache_path.parent
        else:
            resolved = binary_path
            if not os.path.isabs(resolved) and cwd:
                resolved = os.path.join(cwd, resolved)
            if not os.path.isfile(resolved):
                return None
            real = os.path.realpath(resolved)
            try:
                sha = _sha256_file(real)
            except OSError:
                return None
            base_dir = cache_dir if cache_dir is not None else _resolve_cache_dir()

        cache_path = base_dir / f"{sha}.branches.json"
        if cache_path.is_file():
            try:
                raw = json.loads(cache_path.read_text(encoding="utf-8"))
                if (
                    isinstance(raw, dict)
                    and raw.get("schema_version") == _BRANCH_HISTORY_SCHEMA_VERSION
                    and raw.get("binary_sha256") == sha
                ):
                    seen_edges: set[tuple[str, bool]] = set()
                    for item in raw.get("seen_edges") or ():
                        if isinstance(item, list) and len(item) == 2:
                            seen_edges.add((str(item[0]), bool(item[1])))
                    seen_ctx_edges: set[tuple[str, bool, str]] = set()
                    for item in raw.get("seen_ctx_edges") or ():
                        if isinstance(item, list) and len(item) == 3:
                            seen_ctx_edges.add((str(item[0]), bool(item[1]), str(item[2])))
                    seen_path_hashes = {
                        str(x) for x in (raw.get("seen_path_hashes") or ()) if isinstance(x, str)
                    }
                    ctx_flip_counts: dict[tuple[str, bool, str], int] = {}
                    for k, v in (raw.get("ctx_flip_counts") or {}).items():
                        dec = _decode_ctx_key(str(k))
                        if dec is not None and isinstance(v, int) and v > 0:
                            ctx_flip_counts[dec] = v
                    path_flip_counts: dict[str, int] = {
                        str(k): int(v)
                        for k, v in (raw.get("path_flip_counts") or {}).items()
                        if isinstance(v, int) and v > 0
                    }
                    corpus_hex = [
                        str(x) for x in (raw.get("corpus_hex") or ()) if isinstance(x, str)
                    ][:_MAX_PERSISTED_CORPUS]
                    return cls(
                        binary_path=real,
                        binary_sha256=sha,
                        cache_path=cache_path,
                        seen_edges=seen_edges,
                        seen_ctx_edges=seen_ctx_edges,
                        seen_path_hashes=seen_path_hashes,
                        ctx_flip_counts=ctx_flip_counts,
                        path_flip_counts=path_flip_counts,
                        corpus_hex=corpus_hex,
                    )
            except (OSError, json.JSONDecodeError, ValueError, TypeError):
                pass

        return cls(
            binary_path=real,
            binary_sha256=sha,
            cache_path=cache_path,
        )

    def merge_and_save(
        self,
        *,
        edges: set[tuple[str, bool]] | None = None,
        ctx_edges: set[tuple[str, bool, str]] | None = None,
        path_hashes: set[str] | None = None,
        ctx_flips: dict[tuple[str, bool, str], int] | None = None,
        path_flips: dict[str, int] | None = None,
        new_corpus_hex: list[str] | None = None,
    ) -> bool:
        changed = False
        if edges:
            before = len(self.seen_edges)
            if before < _MAX_PERSISTED_BRANCHES:
                for e in edges:
                    if e not in self.seen_edges:
                        self.seen_edges.add(e)
                        if len(self.seen_edges) >= _MAX_PERSISTED_BRANCHES:
                            break
            if len(self.seen_edges) > before:
                changed = True
        if ctx_edges:
            before = len(self.seen_ctx_edges)
            if before < _MAX_PERSISTED_BRANCHES:
                for ce in ctx_edges:
                    if ce not in self.seen_ctx_edges:
                        self.seen_ctx_edges.add(ce)
                        if len(self.seen_ctx_edges) >= _MAX_PERSISTED_BRANCHES:
                            break
            if len(self.seen_ctx_edges) > before:
                changed = True
        if path_hashes:
            before = len(self.seen_path_hashes)
            if before < _MAX_PERSISTED_BRANCHES:
                for ph in path_hashes:
                    if ph not in self.seen_path_hashes:
                        self.seen_path_hashes.add(ph)
                        if len(self.seen_path_hashes) >= _MAX_PERSISTED_BRANCHES:
                            break
            if len(self.seen_path_hashes) > before:
                changed = True
        if ctx_flips:
            for k, delta in ctx_flips.items():
                if delta <= 0:
                    continue
                if k in self.ctx_flip_counts or len(self.ctx_flip_counts) < _MAX_PERSISTED_BRANCHES:
                    self.ctx_flip_counts[k] = self.ctx_flip_counts.get(k, 0) + int(delta)
                    changed = True
        if path_flips:
            for k, delta in path_flips.items():
                if delta <= 0:
                    continue
                if k in self.path_flip_counts or len(self.path_flip_counts) < _MAX_PERSISTED_BRANCHES:
                    self.path_flip_counts[k] = self.path_flip_counts.get(k, 0) + int(delta)
                    changed = True
        if new_corpus_hex:
            existing = set(self.corpus_hex)
            for item_hex in new_corpus_hex:
                if item_hex and item_hex not in existing:
                    self.corpus_hex.append(item_hex)
                    existing.add(item_hex)
                    changed = True
            if len(self.corpus_hex) > _MAX_PERSISTED_CORPUS:
                self.corpus_hex = self.corpus_hex[-_MAX_PERSISTED_CORPUS:]

        if not changed:
            return False

        payload = {
            "schema_version": _BRANCH_HISTORY_SCHEMA_VERSION,
            "binary_sha256": self.binary_sha256,
            "binary_name": os.path.basename(self.binary_path),
            "seen_edges": [[pc, taken] for pc, taken in sorted(self.seen_edges)],
            "seen_ctx_edges": [
                [pc, taken, ctx] for pc, taken, ctx in sorted(self.seen_ctx_edges)
            ],
            "seen_path_hashes": sorted(self.seen_path_hashes),
            "ctx_flip_counts": {
                _encode_ctx_key(k): v for k, v in sorted(self.ctx_flip_counts.items())
            },
            "path_flip_counts": dict(sorted(self.path_flip_counts.items())),
            "corpus_hex": list(self.corpus_hex),
        }
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{self.binary_sha256[:12]}.br.",
                suffix=".tmp",
                dir=str(self.cache_path.parent),
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(payload, stream, separators=(",", ":"))
                os.replace(tmp_name, self.cache_path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        except OSError:
            return False
        return True

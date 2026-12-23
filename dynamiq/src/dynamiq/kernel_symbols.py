"""System-mode Linux kernel and module symbol resolution helpers.

Combines host-side ELF/System.map files with live guest introspection
(/proc/modules, /sys/module/*/sections/*, /proc/kallsyms) over the serial
console so syms, bp_add(module=..., symbol=...), maps, and bt work in
qemu-system sessions without manual shell parsing.
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


_KALLSYMS_TYPE_MAP = {
    "t": "FUNC",
    "w": "FUNC",
    "d": "OBJECT",
    "b": "OBJECT",
    "r": "OBJECT",
    "v": "OBJECT",
    "a": "NOTYPE",
}


def normalize_module_name(name: str) -> str:
    """Normalize a kernel module name or .ko path to Linux's underscore form."""
    text = name.strip()
    if "/" in text or "\\" in text:
        text = os.path.basename(text)
    for suffix in (".ko.xz", ".ko.zst", ".ko.gz", ".ko"):
        if text.endswith(suffix):
            text = text[: -len(suffix)]
            break
    return text.replace("-", "_")


def discover_kernel_files(qemu_args: list[str] | None, cwd: str | None = None) -> dict[str, str | None]:
    """Best-effort discovery of sibling vmlinux / System.map next to -kernel."""
    result: dict[str, str | None] = {"kernel": None, "vmlinux": None, "system_map": None}
    if not qemu_args:
        return result
    kernel_arg: str | None = None
    for idx, arg in enumerate(qemu_args):
        if arg == "-kernel" and idx + 1 < len(qemu_args):
            kernel_arg = qemu_args[idx + 1]
            break
        if arg.startswith("-kernel="):
            kernel_arg = arg.split("=", 1)[1]
            break
    if not kernel_arg:
        return result
    kernel_path = Path(kernel_arg)
    if not kernel_path.is_absolute() and cwd:
        kernel_path = Path(cwd) / kernel_path
    if not kernel_path.exists():
        return result
    resolved_kernel = kernel_path.resolve()
    result["kernel"] = str(resolved_kernel)
    parent = resolved_kernel.parent
    for candidate in (parent / "vmlinux", parent.parent / "vmlinux"):
        if candidate.is_file():
            result["vmlinux"] = str(candidate)
            break
    for candidate in (parent / "System.map", parent.parent / "System.map"):
        if candidate.is_file():
            result["system_map"] = str(candidate)
            break
    return result


def parse_proc_modules(text: str) -> dict[str, dict[str, Any]]:
    """Parse /proc/modules lines into {module_name: {name, size, load_base, sections}}."""
    modules: dict[str, dict[str, Any]] = {}
    for raw in text.splitlines():
        parts = raw.strip().split()
        if len(parts) < 6:
            continue
        name = normalize_module_name(parts[0])
        try:
            size = int(parts[1], 10)
            base = int(parts[5], 16)
        except ValueError:
            continue
        modules[name] = {
            "name": name,
            "size": size,
            "load_base": base,
            "sections": {},
            "path": f"/sys/module/{name}",
        }
    return modules


def parse_module_sections(text: str) -> dict[str, dict[str, int]]:
    """Parse section listings emitted as 'M <mod>' followed by '<sec> <0xaddr>'."""
    sections: dict[str, dict[str, int]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("M "):
            current = normalize_module_name(line[2:])
            sections.setdefault(current, {})
            continue
        if current is None:
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        sec_name, addr_str = parts
        if not sec_name.startswith("."):
            continue
        try:
            addr = int(addr_str, 16)
        except ValueError:
            continue
        if addr != 0:
            sections[current][sec_name] = addr
    return sections


def parse_kallsyms(
    text: str,
    *,
    table: str = "kallsyms",
    kaslr_slide: int = 0,
    name_filter: str | None = None,
    module_filter: str | None = None,
    max_count: int | None = None,
) -> list[dict[str, Any]]:
    """Parse /proc/kallsyms or System.map lines into Dynamiq symbol dicts."""
    items: list[dict[str, Any]] = []
    name_needle = name_filter.lower() if isinstance(name_filter, str) and name_filter else None
    mod_needle = normalize_module_name(module_filter).lower() if isinstance(module_filter, str) and module_filter else None

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        addr_str, sym_char, name = parts[0], parts[1], parts[2]
        if len(sym_char) != 1:
            continue
        try:
            raw_addr = int(addr_str, 16)
        except ValueError:
            continue
        if raw_addr == 0:
            continue
        mod_name: str | None = None
        if len(parts) >= 4 and parts[3].startswith("[") and parts[3].endswith("]"):
            mod_name = normalize_module_name(parts[3][1:-1])
        if mod_needle is not None:
            if mod_name is None or mod_needle not in mod_name.lower():
                continue
        if name_needle is not None and name_needle not in name.lower():
            continue
        loaded = raw_addr + kaslr_slide
        entry: dict[str, Any] = {
            "name": name,
            "table": table,
            "value": hex(raw_addr),
            "loaded_address": hex(loaded),
            "size": 0,
            "type": _KALLSYMS_TYPE_MAP.get(sym_char.lower(), "NOTYPE"),
            "bind": "GLOBAL" if sym_char.isupper() else "LOCAL",
            "visibility": "DEFAULT",
            "section": sym_char,
        }
        if mod_name is not None:
            entry["module"] = mod_name
        items.append(entry)
        if max_count is not None and len(items) >= max_count:
            break
    return items


def read_elf_section_names(path: str | Path) -> dict[str, str]:
    """Return {section_index_str: section_name} from readelf -SW."""
    proc = subprocess.run(
        ["readelf", "-SW", str(path)],
        check=True,
        capture_output=True,
        text=True,
    )
    sections: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        match = re.match(r"\s*\[\s*(\d+)\]\s+(\S+)", line)
        if match:
            sections[match.group(1)] = match.group(2)
    return sections


def read_elf_section_bytes(elf_path: str | Path, section_name: str = ".text", max_bytes: int = 64) -> bytes | None:
    """Read up to max_bytes from a named section of an ELF64 file without spawning subprocesses."""
    try:
        data = Path(elf_path).read_bytes()
    except OSError:
        return None
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2:
        return None
    endian = "<" if data[5] == 1 else ">"
    e_shoff, = struct.unpack_from(f"{endian}Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 58)
    if e_shoff == 0 or e_shentsize < 64 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return None
    shstr_off_pos = e_shoff + e_shstrndx * e_shentsize
    if shstr_off_pos + 64 > len(data):
        return None
    _, _, _, _, shstr_off, shstr_size = struct.unpack_from(f"{endian}IIQQQQ", data, shstr_off_pos)
    shstr = data[shstr_off : shstr_off + shstr_size]
    target_name = section_name.encode("ascii")
    for idx in range(e_shnum):
        pos = e_shoff + idx * e_shentsize
        if pos + 64 > len(data):
            break
        sh_name, _, _, _, sh_offset, sh_size = struct.unpack_from(f"{endian}IIQQQQ", data, pos)
        end = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name:end] if end != -1 else shstr[sh_name:]
        if name == target_name:
            return data[sh_offset : sh_offset + min(sh_size, max_bytes)]
    return None


def read_ko_symbols(
    ko_path: str | Path,
    *,
    module_name: str,
    sections: dict[str, int],
    name_filter: str | None = None,
    max_count: int | None = None,
) -> list[dict[str, Any]]:
    """Read symbols from a host .ko ELF and relocate them using live guest section bases."""
    path_str = str(Path(ko_path).resolve())
    sec_index_to_name = read_elf_section_names(path_str)
    proc = subprocess.run(
        ["readelf", "-Ws", path_str],
        check=True,
        capture_output=True,
        text=True,
    )
    items: list[dict[str, Any]] = []
    current_table: str | None = None
    needle = name_filter.lower() if isinstance(name_filter, str) and name_filter else None
    norm_mod = normalize_module_name(module_name)

    for raw in proc.stdout.splitlines():
        line = raw.strip()
        if line.startswith("Symbol table '"):
            start = line.find("'") + 1
            end = line.find("'", start)
            current_table = line[start:end] if start > 0 and end > start else None
            continue
        if not line or line.startswith("Num:") or ":" not in line:
            continue
        parts = line.split(None, 7)
        if len(parts) < 8:
            continue
        value, size, sym_type, bind, vis, ndx, name = (
            parts[1],
            parts[2],
            parts[3],
            parts[4],
            parts[5],
            parts[6],
            parts[7],
        )
        if ndx in {"UND", "ABS", "COM"} or sym_type == "SECTION" or sym_type == "FILE":
            continue
        if needle and needle not in name.lower():
            continue
        sec_name = sec_index_to_name.get(ndx)
        if sec_name is None or sec_name not in sections:
            continue
        try:
            offset = int(value, 16)
        except ValueError:
            continue
        loaded = sections[sec_name] + offset
        items.append(
            {
                "name": name,
                "table": current_table or ".symtab",
                "value": f"0x{value.lower()}",
                "loaded_address": hex(loaded),
                "size": int(size) if size.isdigit() else 0,
                "type": sym_type,
                "bind": bind,
                "visibility": vis,
                "section": sec_name,
                "module": norm_mod,
                "module_path": path_str,
            }
        )
        if max_count is not None and len(items) >= max_count:
            break
    return items


def read_vmlinux_symbols(
    vmlinux_path: str | Path,
    *,
    kaslr_slide: int = 0,
    name_filter: str | None = None,
    max_count: int | None = None,
) -> list[dict[str, Any]]:
    """Read defined symbols from a host vmlinux ELF, applying kaslr_slide."""
    path_str = str(Path(vmlinux_path).resolve())
    proc = subprocess.run(
        ["readelf", "-Ws", path_str],
        check=True,
        capture_output=True,
        text=True,
    )
    items: list[dict[str, Any]] = []
    current_table: str | None = None
    needle = name_filter.lower() if isinstance(name_filter, str) and name_filter else None

    for raw in proc.stdout.splitlines():
        line = raw.strip()
        if line.startswith("Symbol table '"):
            start = line.find("'") + 1
            end = line.find("'", start)
            current_table = line[start:end] if start > 0 and end > start else None
            continue
        if not line or line.startswith("Num:") or ":" not in line:
            continue
        parts = line.split(None, 7)
        if len(parts) < 8:
            continue
        value, size, sym_type, bind, vis, ndx, name = (
            parts[1],
            parts[2],
            parts[3],
            parts[4],
            parts[5],
            parts[6],
            parts[7],
        )
        if ndx in {"UND", "ABS", "COM"} or sym_type in {"SECTION", "FILE"}:
            continue
        if needle and needle not in name.lower():
            continue
        try:
            raw_addr = int(value, 16)
        except ValueError:
            continue
        if raw_addr == 0:
            continue
        items.append(
            {
                "name": name,
                "table": current_table or ".symtab",
                "value": f"0x{value.lower()}",
                "loaded_address": hex(raw_addr + kaslr_slide),
                "size": int(size) if size.isdigit() else 0,
                "type": sym_type,
                "bind": bind,
                "visibility": vis,
                "section": ndx,
            }
        )
        if max_count is not None and len(items) >= max_count:
            break
    return items


def build_module_query_command() -> str:
    """Shell snippet that prints /proc/modules and /sys/module/*/sections/*."""
    return (
        "echo 0 >/proc/sys/kernel/kptr_restrict 2>/dev/null; "
        "cat /proc/modules 2>/dev/null; "
        "echo __DQ_SECTIONS__; "
        "for d in /sys/module/*/sections; do "
        "[ -d \"$d\" ] || continue; "
        "m=${d#/sys/module/}; m=${m%/sections}; "
        "echo \"M $m\"; "
        "for f in \"$d\"/.text \"$d\"/.text.* \"$d\"/.bss \"$d\"/.data \"$d\"/.rodata \"$d\"/.init.text; do "
        "[ -r \"$f\" ] && printf '%s %s\\n' \"${f##*/}\" \"$(cat \"$f\")\"; "
        "done; "
        "done"
    )


def parse_module_query_output(output: str) -> dict[str, dict[str, Any]]:
    """Combine /proc/modules and /sys/module/*/sections/* output into module records."""
    if "__DQ_SECTIONS__" in output:
        mod_part, sec_part = output.split("__DQ_SECTIONS__", 1)
    else:
        mod_part, sec_part = output, ""
    modules = parse_proc_modules(mod_part)
    sections_by_mod = parse_module_sections(sec_part)
    for mod_name, secs in sections_by_mod.items():
        entry = modules.setdefault(
            mod_name,
            {
                "name": mod_name,
                "size": 0,
                "load_base": 0,
                "sections": {},
                "path": f"/sys/module/{mod_name}",
            },
        )
        entry["sections"] = dict(secs)
        if ".text" in secs:
            entry["load_base"] = secs[".text"]
    return modules


@dataclass(slots=True)
class KernelSymbolCache:
    """Per-session cache of static host files and live guest kernel/module symbols."""

    kernel_path: str | None = None
    vmlinux_path: str | None = None
    system_map_path: str | None = None
    module_paths: dict[str, str] = field(default_factory=dict)
    modules: dict[str, dict[str, Any]] = field(default_factory=dict)
    modules_queried: bool = False
    kaslr_slide: int = 0
    kaslr_checked: bool = False
    kernel_symbols: list[dict[str, Any]] | None = None
    kallsyms_cache: list[dict[str, Any]] = field(default_factory=list)
    ko_symbols_cache: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def clear_live(self) -> None:
        """Clear guest-derived runtime state (e.g. after snapshot restore)."""
        self.modules.clear()
        self.modules_queried = False
        self.kaslr_slide = 0
        self.kaslr_checked = False
        self.kernel_symbols = None
        self.kallsyms_cache.clear()
        self.ko_symbols_cache.clear()

    def register_module_path(self, path: str | Path, name: str | None = None) -> str:
        resolved = str(Path(path).resolve())
        norm = normalize_module_name(name or resolved)
        self.module_paths[norm] = resolved
        self.ko_symbols_cache.pop(norm, None)
        return norm

    def load_host_kernel_symbols(self) -> list[dict[str, Any]]:
        """Load and cache host System.map or vmlinux symbols if available."""
        if self.kernel_symbols is not None:
            return self.kernel_symbols
        if self.system_map_path and Path(self.system_map_path).is_file():
            self.kernel_symbols = parse_kallsyms(
                Path(self.system_map_path).read_text(errors="replace"),
                table="System.map",
                kaslr_slide=self.kaslr_slide,
            )
            return self.kernel_symbols
        if self.vmlinux_path and Path(self.vmlinux_path).is_file():
            self.kernel_symbols = read_vmlinux_symbols(
                self.vmlinux_path,
                kaslr_slide=self.kaslr_slide,
            )
            return self.kernel_symbols
        self.kernel_symbols = []
        return self.kernel_symbols

    def load_host_module_symbols(self, mod_name: str) -> list[dict[str, Any]]:
        """Load and cache symbols for one host .ko relocated by its live sections."""
        norm = normalize_module_name(mod_name)
        if norm in self.ko_symbols_cache:
            return self.ko_symbols_cache[norm]
        ko_path = self.module_paths.get(norm)
        mod_info = self.modules.get(norm)
        if not ko_path or not mod_info or not Path(ko_path).is_file():
            return []
        sections = dict(mod_info.get("sections") or {})
        if not sections and mod_info.get("load_base"):
            sections[".text"] = int(mod_info["load_base"])
        if not sections:
            return []
        syms = read_ko_symbols(ko_path, module_name=norm, sections=sections)
        self.ko_symbols_cache[norm] = syms
        return syms

    def merge_kallsyms(self, entries: list[dict[str, Any]]) -> None:
        if not entries:
            return
        seen = {(item.get("name"), item.get("loaded_address")) for item in self.kallsyms_cache}
        for item in entries:
            key = (item.get("name"), item.get("loaded_address"))
            if key not in seen:
                self.kallsyms_cache.append(item)
                seen.add(key)

    def lookup_table(self) -> list[tuple[int, str]]:
        """Build a sorted (address, name) table from all cached/host sources (passive)."""
        by_addr: dict[int, str] = {}
        for item in self.load_host_kernel_symbols():
            addr = item.get("loaded_address")
            name = item.get("name")
            if isinstance(addr, str) and isinstance(name, str):
                try:
                    by_addr[int(addr, 16)] = name
                except ValueError:
                    pass
        for item in self.kallsyms_cache:
            addr = item.get("loaded_address")
            name = item.get("name")
            if isinstance(addr, str) and isinstance(name, str):
                try:
                    mod = item.get("module")
                    label = f"{name} [{mod}]" if isinstance(mod, str) and mod else name
                    by_addr[int(addr, 16)] = label
                except ValueError:
                    pass
        for mod_name in list(self.module_paths):
            for item in self.load_host_module_symbols(mod_name):
                addr = item.get("loaded_address")
                name = item.get("name")
                if isinstance(addr, str) and isinstance(name, str):
                    try:
                        by_addr[int(addr, 16)] = f"{name} [{mod_name}]"
                    except ValueError:
                        pass
        return sorted(by_addr.items(), key=lambda pair: pair[0])

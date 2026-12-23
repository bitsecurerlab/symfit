"""
Scripting API for autonomous program analysis.

ScriptSession provides a pythonic interface for autonomous systems to control
and analyze target programs. It wraps AnalysisSession with context manager support,
convenience methods, and transparent error handling.

Example:
    with ScriptSession(target="/bin/ls", args=["--help"]) as session:
        session.bp_add("0x401000")
        result = session.step(5)
        regs = session.get_registers(["rip", "rax"])
        print(f"Registers: {regs['result']}")
"""

from __future__ import annotations

from typing import Any

from .backends.base import BackendAdapter
from .backends.qemu_user_instrumented import QemuUserInstrumentedBackend
from .backends.qemu_system_instrumented import QemuSystemInstrumentedBackend
from .errors import InvalidStateError
from .session import AnalysisSession, SessionConfig


class ScriptSession:
    """
    Pythonic wrapper around AnalysisSession for autonomous program analysis.

    Provides:
    - Context manager support for automatic cleanup
    - Simplified initialization with sensible defaults
    - AnalysisSession methods exposed as transparent delegates
    - Convenience methods for common autonomous workflows
    - Standardized error handling and responses

    Attributes:
        target: Path to target binary
        args: Command-line arguments for target
        session: Underlying AnalysisSession instance (access for advanced use)
    """

    def __init__(
        self,
        target: str,
        args: list[str] | None = None,
        backend: BackendAdapter | None = None,
        config: SessionConfig | None = None,
        cwd: str | None = None,
        qemu_config: dict[str, Any] | None = None,
        auto_start: bool = False,
    ):
        """
        Initialize ScriptSession.

        Automatically configures QEMU for autonomous RPC-based analysis:
        - Auto-detects QEMU binary path (tries: repo build, system qemu, then guesses)
        - Creates RPC socket for command/control communication
        - Creates trace file for event capture
        - Auto-configures socket paths in system temp directory
        - Enables launch by default for convenient standalone usage
        - All auto-detection can be overridden via qemu_config parameter

        Args:
            target: Path to target binary to analyze
            args: Command-line arguments for target (default: None)
            backend: Backend adapter (default: QemuUserInstrumentedBackend)
            config: Session configuration (default: SessionConfig with defaults)
            cwd: Working directory for target (default: None)
            qemu_config: QEMU-specific configuration to override defaults (default: None)
                - Uses RPC mode by default for all communication
                - Keys: 'launch', 'qemu_user_path', 'instrumentation_rpc_socket_path',
                        'instrumentation_trace_file_path'
                - All missing keys are auto-detected
            auto_start: If True, start session immediately (default: False)

        Raises:
            ValueError: If target is empty or None

        Example:
            # Simplest usage - RPC auto-configured
            with ScriptSession(target="/bin/ls", args=["--help"]) as session:
                session.step(5)  # RPC command

            # Override specific settings
            with ScriptSession(
                target="/bin/ls",
                qemu_config={"qemu_user_path": "/custom/qemu-x86_64"}
            ) as session:
                pass
        """
        if not target:
            raise ValueError("target must be non-empty")

        self.target = target
        self.args = args or []
        self.cwd = cwd
        
        # Merge user-provided qemu_config with defaults that enable RPC auto-detection
        # Setting 'launch': True enables QEMU path auto-detection and RPC socket creation
        default_qemu_config = {"launch": True}
        self.qemu_config = {**default_qemu_config, **(qemu_config or {})}

        # Initialize backend and config
        if backend is None:
            # Auto-detect backend based on qemu_config
            qemu_mode = (qemu_config or {}).get("mode", "user")
            if qemu_mode == "system":
                self._backend = QemuSystemInstrumentedBackend()
            else:
                self._backend = QemuUserInstrumentedBackend()
        else:
            self._backend = backend
        self._config = config or SessionConfig()
        self._session = AnalysisSession(backend=self._backend, config=self._config)

        if auto_start:
            self.start()

    @classmethod
    def system(
        cls,
        *,
        qemu_args: list[str],
        qemu_system_path: str | None = None,
        arch: str = "x86_64",
        cwd: str | None = None,
        vmlinux: str | None = None,
        system_map: str | None = None,
        modules: dict[str, str] | list[str] | None = None,
        qemu_config: dict[str, Any] | None = None,
        auto_start: bool = False,
    ) -> ScriptSession:
        """Create a session that launches an instrumented qemu-system VM."""
        config = {
            "mode": "system",
            "arch": arch,
            "qemu_args": list(qemu_args),
            **(qemu_config or {}),
        }
        if qemu_system_path:
            config["qemu_system_path"] = qemu_system_path
        if vmlinux:
            config["vmlinux"] = vmlinux
        if system_map:
            config["system_map"] = system_map
        if modules is not None:
            config["modules"] = modules
        return cls(
            target="qemu-system",
            args=[],
            cwd=cwd,
            qemu_config=config,
            auto_start=auto_start,
        )

    # Context Manager Support
    # =======================

    def __enter__(self) -> ScriptSession:
        """Enter context manager: start session if not already started."""
        if self._session.state.session_status == "not_started":
            self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        """Exit context manager: close session and cleanup."""
        try:
            self.close()
        except Exception:
            pass  # Suppress cleanup errors
        return False

    # Session Lifecycle (3 methods)
    # =============================

    def start(self) -> dict[str, Any]:
        """
        Start the analysis session and launch target program.

        Automatically:
        - Detects target architecture (32-bit vs 64-bit) from ELF header
        - Selects appropriate QEMU binary (qemu-i386 or qemu-x86_64)
        - Searches for QEMU in: merged SymFit build artifacts, then system PATH
        - Creates RPC socket in system temp directory
        - Creates trace file for event capture
        - Launches QEMU with instrumentation enabled
        - All communication with QEMU uses RPC

        No manual configuration needed - all auto-detected from target binary.

        Returns:
            Response dict with session state and result.

        Raises:
            InvalidStateError: If session already started or QEMU not found
        """
        return self._session.start(
            target=self.target,
            args=self.args,
            cwd=self.cwd,
            qemu_config=self.qemu_config,
        )

    def close(self) -> dict[str, Any]:
        """
        Close the analysis session and cleanup resources.

        Returns:
            Response dict with session state.
        """
        return self._session.close()

    def capabilities(self) -> dict[str, Any]:
        """
        Get backend capabilities.

        Returns:
            Response dict containing capability information.
        """
        return self._session.capabilities()

    # Execution Control (8 methods)
    # =============================

    def run(self, timeout: float = 5.0) -> dict[str, Any]:
        """
        Resume target execution until timeout or event.

        Args:
            timeout: Time in seconds to execute (default: 5.0)

        Returns:
            Response dict with execution result.

        Raises:
            InvalidStateError: If session not started
        """
        return self._session.resume(timeout=timeout)

    def pause(self, timeout: float = 5.0) -> dict[str, Any]:
        """
        Pause target execution.

        Args:
            timeout: Time in seconds to wait for pause (default: 5.0)

        Returns:
            Response dict with paused state.
        """
        return self._session.pause(timeout=timeout)

    def step(self, count: int = 1, timeout: float = 5.0) -> dict[str, Any]:
        """
        Step target execution N instructions.

        Args:
            count: Number of instructions to step (default: 1)
            timeout: Time in seconds for step (default: 5.0)

        Returns:
            Response dict with execution result.

        Raises:
            InvalidStateError: If session not started
        """
        return self._session.step(count=count, timeout=timeout)

    def advance(self, mode: str, count: int | None = None, timeout: float = 5.0) -> dict[str, Any]:
        """
        Advance target execution using the unified execution-control API.

        Args:
            mode: One of ``continue``, ``insn``, ``bb``, or ``return``
            count: Optional count for ``insn`` and ``bb`` modes
            timeout: Time in seconds for execution (default: 5.0)

        Returns:
            Response dict with execution result.

        Raises:
            InvalidStateError: If session not started or arguments are invalid
        """
        return self._session.advance(mode=mode, count=count, timeout=timeout)

    def advance_basic_blocks(self, count: int = 1, timeout: float = 5.0) -> dict[str, Any]:
        """
        Advance target execution N basic blocks.

        Args:
            count: Number of basic blocks to advance (default: 1)
            timeout: Time in seconds for execution (default: 5.0)

        Returns:
            Response dict with execution result.

        Raises:
            InvalidStateError: If session not started
        """
        return self._session.advance_basic_blocks(count=count, timeout=timeout)

    def run_until_address(self, address: str, timeout: float = 5.0) -> dict[str, Any]:
        """
        Run until target reaches specific address.

        Args:
            address: Target address (hex or decimal string)
            timeout: Time in seconds to execute (default: 5.0)

        Returns:
            Response dict with execution result.

        Raises:
            InvalidStateError: If session not started or address invalid
        """
        return self._session.run_until_address(address=address, timeout=timeout)

    def break_at_addresses(
        self,
        addresses: list[str],
        timeout: float = 5.0,
        max_steps: int = 10000,
    ) -> dict[str, Any]:
        """
        Run until target hits any of specified addresses.

        Args:
            addresses: List of target addresses (hex or decimal strings)
            timeout: Time in seconds per step (default: 5.0)
            max_steps: Maximum steps before timeout (default: 10000)

        Returns:
            Response dict with matched address and steps taken.

        Raises:
            InvalidStateError: If session not started or no addresses provided
        """
        return self._session.break_at_addresses(addresses=addresses, timeout=timeout, max_steps=max_steps)

    def resume(self, timeout: float = 5.0) -> dict[str, Any]:
        """
        Alias for run() - resume target execution.

        Args:
            timeout: Time in seconds to execute (default: 5.0)

        Returns:
            Response dict with execution result.
        """
        return self.run(timeout=timeout)

    # Breakpoint Management (4 methods)
    # =================================

    def bp_add(
        self,
        address: str | None = None,
        *,
        module: str | None = None,
        offset: int | str | None = None,
        symbol: str | None = None,
        root: int | str | None = None,
        privilege: int | None = None,
    ) -> dict[str, Any]:
        """
        Add breakpoint by absolute address, module-relative offset, or symbol.
        System mode: root (cr3/ttbr0_el1) and privilege (CPL/EL) restrict where it fires.

        Args:
            address: Absolute address for breakpoint (hex or decimal string)
            module: Mapped module path or basename for module-relative lookup
            offset: Offset from module load base (integer or hex string)
            symbol: Symbol name to resolve, optionally within module

        Returns:
            Response dict with breakpoint list.

        Raises:
            InvalidStateError: If the breakpoint target is invalid
        """
        return self._session.bp_add(
            address=address,
            module=module,
            offset=offset,
            symbol=symbol,
            **({"root": root} if root is not None else {}),
            **({"privilege": privilege} if privilege is not None else {}),
        )

    def bp_del(self, address: str) -> dict[str, Any]:
        """
        Remove breakpoint at address.

        Args:
            address: Address to remove (hex or decimal string)

        Returns:
            Response dict with updated breakpoint list.
        """
        return self._session.bp_del(address=address)

    def bp_list(self) -> dict[str, Any]:
        """
        List all active breakpoints.

        Returns:
            Response dict containing list of breakpoint addresses.
        """
        return self._session.bp_list()

    def bp_clear(self) -> dict[str, Any]:
        """
        Clear all breakpoints.

        Returns:
            Response dict with empty breakpoint list.
        """
        return self._session.bp_clear()

    def bp_run(self, timeout: float = 5.0, max_steps: int = 10000) -> dict[str, Any]:
        """
        Execute until hitting any configured breakpoint.

        Args:
            timeout: Time in seconds per step (default: 5.0)
            max_steps: Maximum steps before timeout (default: 10000)

        Returns:
            Response dict with result.

        Raises:
            InvalidStateError: If no breakpoints configured
        """
        return self._session.bp_run(timeout=timeout, max_steps=max_steps)

    def watch(self, address: int | str, size: int, mode: str = "write") -> dict[str, Any]:
        """
        Arm a persistent memory watchpoint.

        Args:
            address: Guest address to watch (integer or hex string)
            size: Number of bytes in the watched range
            mode: Watch mode; currently only "write" is supported

        Returns:
            Response dict with armed watchpoints.
        """
        return self._session.watch(address=address, size=size, mode=mode)

    def watch_clear(self) -> dict[str, Any]:
        """
        Clear all memory watchpoints.

        Returns:
            Response dict with an empty watchpoint list.
        """
        return self._session.watch_clear()

    # State Inspection (7 methods)
    # ============================

    def get_state(self) -> dict[str, Any]:
        """
        Get complete session state snapshot.

        The state view is the main summary surface for autonomous workflows. In
        addition to lifecycle and PC fields, it includes cached symbolic
        summaries such as:
        - ``symbolic_registers`` after ``get_registers()``
        - ``recent_symbolic_pcs`` after ``recent_path_constraints()``

        Returns:
            Response dict with full ExecutionState.
        """
        return self._session.get_state()

    def get_registers(self, names: list[str] | None = None) -> dict[str, Any]:
        """
        Read CPU registers.

        Args:
            names: List of register names to read (default: None = all)

        Returns:
            Response dict with register values.

        Raises:
            InvalidStateError: If session not started
        """
        return self._session.get_registers(names=names)

    def read_memory(self, address: str, size: int, address_space: str | None = None) -> dict[str, Any]:
        """
        Read memory from target.

        Args:
            address: Memory address (hex or decimal string)
            size: Number of bytes to read
            address_space: Optional address space, for example "physical" in system mode

        Returns:
            Response dict with memory bytes.

        Raises:
            InvalidStateError: If size exceeds max or address invalid
        """
        return self._session.read_memory(address=address, size=size, address_space=address_space)

    def read_symbolic_memory(self, address: str, size: int) -> dict[str, Any]:
        """Read symbolic labels and expressions for a paused guest range."""
        return self._session.read_symbolic_memory(address=address, size=size)

    def mem_search(
        self,
        pattern: bytes | str,
        start: int | str | None = None,
        end: int | str | None = None,
        *,
        max_matches: int | None = None,
        chunk_size: int | None = None,
    ) -> dict[str, Any]:
        """
        Search guest memory for a byte pattern.

        Args:
            pattern: Bytes to search for. Strings are encoded as latin-1.
            start: Optional start address. Must be paired with end.
            end: Optional exclusive end address. Must be paired with start.
            max_matches: Optional maximum number of matches to return.
            chunk_size: Optional read chunk size.

        Returns:
            Response dict with hex address matches.
        """
        return self._session.mem_search(
            pattern=pattern,
            start=start,
            end=end,
            max_matches=max_matches,
            chunk_size=chunk_size,
        )

    def backtrace(self, max_frames: int = 16) -> dict[str, Any]:
        """
        Build stack backtrace with symbol resolution.

        Args:
            max_frames: Maximum frames to trace (default: 16)

        Returns:
            Response dict with backtrace frames.

        Raises:
            InvalidStateError: If unable to determine instruction pointer
        """
        return self._session.backtrace(max_frames=max_frames)

    def disassemble(self, address: str, count: int = 16) -> dict[str, Any]:
        """
        Disassemble instructions from address.

        Args:
            address: Starting address (hex or decimal string)
            count: Number of instructions (default: 16)

        Returns:
            Response dict with disassembled instructions.

        Raises:
            InvalidStateError: If count exceeds max or address invalid
        """
        return self._session.disassemble(address=address, count=count)

    def list_memory_maps(self) -> dict[str, Any]:
        """
        Get process memory layout/maps.

        Returns:
            Response dict with memory regions.
        """
        return self._session.list_memory_maps()

    def symbols(
        self,
        max_count: int = 500,
        name_filter: str | None = None,
        module_filter: str | None = None,
        include_modules: bool = False,
    ) -> dict[str, Any]:
        """
        Query ELF or kernel/module symbols with automatic PIE / KASLR / module-base handling.

        Args:
            max_count: Maximum symbols to return (default: 500)
            name_filter: Filter symbols by name substring (default: None)
            module_filter: Filter by loaded module name (default: None)
            include_modules: Include loaded module symbols (default: False)

        Returns:
            Response dict with symbol table.

        Raises:
            InvalidStateError: If target binary not accessible
        """
        return self._session.symbols(
            max_count=max_count,
            name_filter=name_filter,
            module_filter=module_filter,
            include_modules=include_modules,
        )

    def guest_exec(self, command: str, timeout: float = 10.0) -> dict[str, Any]:
        """Run a shell command on the guest serial console (system mode) and return its output."""
        return self._session.guest_exec(command=command, timeout=timeout)

    def probe_kernel(
        self,
        *,
        trigger_command: str,
        target_addresses: list[str],
        avoid_addresses: list[str] | None = None,
        input_hex: str | None = None,
        snapshot_id: str | None = None,
        symbolize_at: str | None = None,
        symbolize_buffer: str | None = None,
        symbolize_length: int | str | None = None,
        symbolize_register: str | None = None,
        privilege: int | None = 0,
        completion_marker: str = "/ # ",
        timeout: float = 20.0,
        constraint_limit: int = 128,
        include_registers: bool = False,
        include_backtrace: bool = False,
        disassemble_count: int = 0,
    ) -> dict[str, Any]:
        """Run a single concrete or symbolic kernel probe in an active system-mode VM."""
        from .workflows.kernel import run_probe_kernel

        args: dict[str, Any] = {
            "trigger_command": trigger_command,
            "target_addresses": list(target_addresses or []),
            "avoid_addresses": list(avoid_addresses or []),
            "privilege": privilege,
            "completion_marker": completion_marker,
            "timeout": timeout,
            "constraint_limit": constraint_limit,
            "include_registers": include_registers,
            "include_backtrace": include_backtrace,
            "disassemble_count": disassemble_count,
        }
        if input_hex is not None:
            args["input_hex"] = input_hex
        if snapshot_id is not None:
            args["snapshot_id"] = snapshot_id
        if symbolize_at is not None:
            args["symbolize_at"] = symbolize_at
        if symbolize_buffer is not None:
            args["symbolize_buffer"] = symbolize_buffer
        if symbolize_buffer is not None:
            args["symbolize_buffer"] = symbolize_buffer
        if symbolize_length is not None:
            args["symbolize_length"] = symbolize_length
        if symbolize_register is not None:
            args["symbolize_register"] = symbolize_register
        if symbolize_register is not None:
            args["symbolize_register"] = symbolize_register
        return run_probe_kernel(args, self._session)

    def kernel_concolic_search(
        self,
        *,
        trigger_command: str,
        target_addresses: list[str] | None = None,
        symbolize_at: str,
        symbolize_buffer: str | None = None,
        symbolize_length: int | str | None = None,
        symbolize_register: str | None = None,
        avoid_addresses: list[str] | None = None,
        input_length: int = 32,
        seed_hex: str | None = None,
        seed_utf8: str | None = None,
        fill_byte: int = 0,
        snapshot_id: str | None = None,
        focus_module: str | None = None,
        privilege: int | None = 0,
        completion_marker: str = "/ # ",
        max_iterations: int = 64,
        max_solves: int = 256,
        max_flips_per_run: int = 3,
        constraint_limit: int = 128,
        step_timeout: float = 20.0,
        time_budget_s: float = 90.0,
    ) -> dict[str, Any]:
        """Run automated concolic SMT search inside an active system-mode VM."""
        from .workflows.kernel import run_kernel_concolic_search

        args: dict[str, Any] = {
            "trigger_command": trigger_command,
            "target_addresses": list(target_addresses or []),
            "avoid_addresses": list(avoid_addresses or []),
            "symbolize_at": symbolize_at,
            "input_length": input_length,
            "fill_byte": fill_byte,
            "privilege": privilege,
            "completion_marker": completion_marker,
            "max_iterations": max_iterations,
            "max_solves": max_solves,
            "max_flips_per_run": max_flips_per_run,
            "constraint_limit": constraint_limit,
            "step_timeout": step_timeout,
            "time_budget_s": time_budget_s,
        }
        if symbolize_buffer is not None:
            args["symbolize_buffer"] = symbolize_buffer
        if symbolize_length is not None:
            args["symbolize_length"] = symbolize_length
        if symbolize_register is not None:
            args["symbolize_register"] = symbolize_register
        if seed_hex is not None:
            args["seed_hex"] = seed_hex
        if seed_utf8 is not None:
            args["seed_utf8"] = seed_utf8
        if snapshot_id is not None:
            args["snapshot_id"] = snapshot_id
        if focus_module is not None:
            args["focus_module"] = focus_module
        return run_kernel_concolic_search(args, self._session)

    def symbolize_memory(self, address: str, size: int, name: str | None = None) -> dict[str, Any]:
        """
        Mark a paused guest memory range symbolic.

        Args:
            address: Guest address to symbolize
            size: Number of bytes to symbolize
            name: Optional symbolic variable hint

        Returns:
            Response dict with symbolization result.
        """
        return self._session.symbolize_memory(address=address, size=size, name=name)

    def symbolize_register(self, register: str, name: str | None = None) -> dict[str, Any]:
        """
        Mark a paused guest register symbolic.

        Args:
            register: Register name
            name: Optional symbolic variable hint

        Returns:
            Response dict with symbolization result.
        """
        return self._session.symbolize_register(register=register, name=name)

    def get_symbolic_expression(self, label: str) -> dict[str, Any]:
        """
        Render a symbolic expression for one label.

        Args:
            label: Symbolic label as a hex string

        Returns:
            Response dict with expression details.
        """
        return self._session.get_symbolic_expression(label=label)

    def recent_path_constraints(self, limit: int = 16) -> dict[str, Any]:
        """
        Return recent path-condition events discovered during execution.

        Args:
            limit: Maximum number of recent entries to return

        Returns:
            Response dict with recent path constraints.
        """
        return self._session.recent_path_constraints(limit=limit)

    def path_constraint_closure(self, label: str) -> dict[str, Any]:
        """
        Return the nested path-constraint closure for one label.

        Args:
            label: Root path-constraint label

        Returns:
            Response dict with root and nested constraints.
        """
        return self._session.path_constraint_closure(label=label)

    def solve_path_constraint(self, label: str, negate: bool = True) -> dict[str, Any]:
        """
        Solve a path-constraint label for its current or opposite direction.

        Args:
            label: Root path-constraint label
            negate: Solve for the opposite branch when true

        Returns:
            Response dict with concrete byte assignments and any assumptions.
        """
        return self._session.solve_path_constraint(label=label, negate=negate)

    def get_path_constraint_smt2(self, label: str, negate: bool = True) -> dict[str, Any]:
        """Export a recorded path constraint and its context as SMT-LIB2.

        Args:
            label: Recorded branch-condition label
            negate: Export the opposite branch direction when true

        Returns:
            Response dict with SMT-LIB2 text and branch-direction metadata.
        """
        return self._session.get_path_constraint_smt2(label=label, negate=negate)

    def get_path_constraint_evaluated(self, label: str, negate: bool = True) -> dict[str, Any]:
        """Export a recorded path constraint as SMT-LIB2 and evaluated text.

        Args:
            label: Recorded branch-condition label
            negate: Export the opposite branch direction when true

        Returns:
            Response dict with SMT-LIB2, evaluated text, and direction metadata.
        """
        return self._session.get_path_constraint_evaluated(label=label, negate=negate)

    def begin_value_solver_capture(self) -> dict[str, Any]:
        """Start a scoped native value-solver capture."""
        return self._session.begin_value_solver_capture()

    def begin_value_query_capture(self) -> dict[str, Any]:
        """Reset recorded query state before following an approved seed path."""
        return self._session.begin_value_query_capture()

    def query_value_range(
        self, label: str, lo: int | str = 0, hi: int | str = 0,
        base: int | str = 0, relaxation: str = "auto",
    ) -> dict[str, Any]:
        """Return structured range candidates and relaxation provenance."""
        return self._session.query_value_range(
            label=label, lo=lo, hi=hi, base=base, relaxation=relaxation
        )

    def query_value_eq(
        self, label: str, target: int | str, relaxation: str = "auto",
    ) -> dict[str, Any]:
        """Return a structured equality candidate or a non-fatal solver result."""
        return self._session.query_value_eq(
            label=label, target=target, relaxation=relaxation
        )

    def export_value_solver(self, label: str) -> dict[str, Any]:
        """Export a value label with native Symsan/Z3 target and path SMT2."""
        return self._session.export_value_solver(label=label)


    def set_constraint_pc_filter(self, ranges: list[dict[str, str]]) -> dict[str, Any]:
        """Install PC-range filter to exclude constraints from specified address ranges.

        Args:
            ranges: List of {"start": "0x...", "end": "0x..."} dicts.
        """
        return self._session.set_constraint_pc_filter(ranges=ranges)

    def clear_constraint_pc_filter(self) -> dict[str, Any]:
        """Remove all constraint PC-range filters."""
        return self._session.clear_constraint_pc_filter()

    def get_constraint_pc_filter(self) -> dict[str, Any]:
        """Return the currently installed PC-range filters."""
        return self._session.get_constraint_pc_filter()

    # I/O Operations (4 methods)
    # ==========================

    def write_stdin(self, data: str | bytes, symbolic: bool = False) -> dict[str, Any]:
        """
        Write data to target's stdin.

        Args:
            data: String or bytes to write
            symbolic: Queue this stdin chunk for symbolic labeling when the guest consumes it

        Returns:
            Response dict with I/O result.

        Raises:
            InvalidStateError: If session not started
        """
        return self._session.write_stdin(data=data, symbolic=symbolic)

    def write_stdin_and_advance(
        self,
        data: str | bytes,
        symbolic: bool = False,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        """
        Write stdin and atomically wait for the next continue stop.

        Use this when stdin will unblock the target and a separate
        write_stdin()+advance() pair could race with a breakpoint hit.
        """
        return self._session.write_stdin_and_advance(data=data, symbolic=symbolic, timeout=timeout)

    def close_stdin(self) -> dict[str, Any]:
        """
        Close target stdin to signal EOF.

        Returns:
            Response dict with close result.

        Raises:
            InvalidStateError: If session not started
        """
        return self._session.close_stdin()

    def read_stdout(self, cursor: int = 0, max_chars: int = 4096) -> dict[str, Any]:
        """
        Read from target's stdout buffer.

        Args:
            cursor: Starting position in buffer (default: 0)
            max_chars: Maximum characters to read (default: 4096)

        Returns:
            Response dict with stdout content.
        """
        return self._session.read_stdout(cursor=cursor, max_chars=max_chars)

    def read_stderr(self, cursor: int = 0, max_chars: int = 4096) -> dict[str, Any]:
        """
        Read from target's stderr buffer.

        Args:
            cursor: Starting position in buffer (default: 0)
            max_chars: Maximum characters to read (default: 4096)

        Returns:
            Response dict with stderr content.
        """
        return self._session.read_stderr(cursor=cursor, max_chars=max_chars)

    # Execution Tracing (4 methods)
    # =============================

    def trace_start(
        self,
        event_types: list[str] | None = None,
        address_ranges: list[tuple[str, str]] | None = None,
    ) -> dict[str, Any]:
        """
        Start execution tracing with optional filters.

        Args:
            event_types: Event types to capture (e.g., ["basic_block", "branch"])
            address_ranges: Address ranges to trace (list of (start, end) tuples)

        Returns:
            Response dict with trace configuration.
        """
        return self._session.trace_start(event_types=event_types, address_ranges=address_ranges)

    def trace_stop(self) -> dict[str, Any]:
        """
        Stop execution tracing.

        Returns:
            Response dict with trace status.
        """
        return self._session.trace_stop()

    def trace_status(self) -> dict[str, Any]:
        """
        Get current tracing status and configuration.

        Returns:
            Response dict with trace state.
        """
        return self._session.trace_status()

    def trace_get(self, limit: int = 100, since_start: bool = True) -> dict[str, Any]:
        """
        Retrieve trace entries.

        Args:
            limit: Maximum entries to return (default: 100)
            since_start: If True, get entries since trace start (default: True)

        Returns:
            Response dict with trace entries.
        """
        return self._session.trace_get(limit=limit, since_start=since_start)

    # Event Inspection (2 methods)
    # ============================

    def get_recent_events(
        self,
        limit: int = 100,
        event_types: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Get recent execution events.

        Args:
            limit: Maximum events to return (default: 100)
            event_types: Filter by event types (default: None = all)

        Returns:
            Response dict with recent events.
        """
        return self._session.get_recent_events(limit=limit, event_types=event_types)

    def get_trace(self, limit: int = 100) -> dict[str, Any]:
        """
        Get trace entries (alias for trace_get).

        Args:
            limit: Maximum entries to return (default: 100)

        Returns:
            Response dict with trace entries.
        """
        return self._session.get_trace(limit=limit)

    # Snapshots (3 methods)
    # ====================

    def take_snapshot(self, name: str | None = None) -> dict[str, Any]:
        """
        Capture execution state snapshot.

        Args:
            name: Optional name for snapshot (default: None)

        Returns:
            Response dict with snapshot metadata.
        """
        return self._session.take_snapshot(name=name)

    def restore_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        """
        Restore execution from snapshot.

        Args:
            snapshot_id: ID of snapshot to restore

        Returns:
            Response dict with restored state.
        """
        return self._session.restore_snapshot(snapshot_id=snapshot_id)

    def diff_snapshots(self, left_id: str, right_id: str) -> dict[str, Any]:
        """
        Compare two snapshots for differences.

        Args:
            left_id: First snapshot ID
            right_id: Second snapshot ID

        Returns:
            Response dict with differences.
        """
        return self._session.diff_snapshots(left_id=left_id, right_id=right_id)

    # Annotations (2 methods)
    # ======================

    def annotate(
        self,
        address: str,
        note: str,
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Add annotation at address.

        Args:
            address: Target address
            note: Annotation text
            tags: Optional tags for categorization

        Returns:
            Response dict with annotation metadata.
        """
        return self._session.annotate(address=address, note=note, tags=tags)

    def list_annotations(self, address: str | None = None) -> dict[str, Any]:
        """
        List annotations.

        Args:
            address: If specified, list annotations at this address (default: None = all)

        Returns:
            Response dict with annotations.
        """
        return self._session.list_annotations(address=address)

    # Convenience Methods for Autonomous Workflows
    # =============================================

    def run_until_breakpoint(
        self,
        timeout: float = 5.0,
        max_steps: int = 10000,
    ) -> dict[str, Any]:
        """
        Execute until hitting any configured breakpoint.

        Convenience wrapper around bp_run.

        Args:
            timeout: Time in seconds per step (default: 5.0)
            max_steps: Maximum steps before timeout (default: 10000)

        Returns:
            Response dict with result.

        Raises:
            InvalidStateError: If no breakpoints configured
        """
        return self.bp_run(timeout=timeout, max_steps=max_steps)

    def trace_region(
        self,
        start_address: str,
        end_address: str,
        event_types: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Start tracing specific address range.

        Args:
            start_address: Start of region
            end_address: End of region
            event_types: Event types to capture (default: None = all)

        Returns:
            Response dict with trace configuration.
        """
        address_ranges = [(start_address, end_address)]
        return self.trace_start(event_types=event_types, address_ranges=address_ranges)

    def inspect_function(self, address: str, max_instructions: int = 64) -> dict[str, Any]:
        """
        Inspect function at address: disassemble + get symbols.

        Args:
            address: Function address
            max_instructions: Max instructions to disassemble (default: 64)

        Returns:
            Response dict with disassembly result.
        """
        return self.disassemble(address=address, count=max_instructions)

    def wait_for_condition(
        self,
        condition_fn: callable,
        timeout: float = 5.0,
        step_size: int = 1,
        max_iterations: int = 1000,
    ) -> bool:
        """
        Execute until condition_fn(session.get_state()) returns True.

        Args:
            condition_fn: Callable that takes state dict, returns bool
            timeout: Time per step in seconds (default: 5.0)
            step_size: Instructions per iteration (default: 1)
            max_iterations: Maximum iterations before timeout (default: 1000)

        Returns:
            True if condition met, False if max_iterations exceeded.

        Example:
            session.wait_for_condition(
                lambda state: state.get('rip') == '0x401234'
            )
        """
        for _ in range(max_iterations):
            state = self.get_state()
            if condition_fn(state.get("state", {})):
                return True
            self.step(count=step_size, timeout=timeout)
        return False

    def assert_state(self, key: str, expected: Any) -> bool:
        """
        Assert that session state contains expected value.

        Args:
            key: State key (dot-notation supported for nested: "result.registers.rip")
            expected: Expected value

        Returns:
            True if assertion passes.

        Raises:
            AssertionError: If assertion fails.
        """
        state = self.get_state().get("state", {})
        keys = key.split(".")
        value = state
        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
            else:
                raise AssertionError(f"Cannot traverse key {key}: {k} not found in {value}")

        if value != expected:
            raise AssertionError(f"State {key} = {value}, expected {expected}")
        return True

    # Property Accessors for Common State Values
    # ==========================================

    @property
    def session(self) -> AnalysisSession:
        """Access underlying AnalysisSession for advanced use."""
        return self._session

    @property
    def state(self) -> dict[str, Any]:
        """Get current ExecutionState as dict, including cached symbolic summaries."""
        return self._session.state.to_dict()

    @property
    def pc(self) -> str | None:
        """Get current program counter."""
        return self._session.state.pc

    @property
    def status(self) -> str:
        """Get session status (not_started|idle|paused|running|exited|closed)."""
        return self._session.state.session_status

    @property
    def is_running(self) -> bool:
        """Check if session is currently executing."""
        return self.status == "running"

    @property
    def is_paused(self) -> bool:
        """Check if session is paused."""
        return self.status == "paused"

    @property
    def is_started(self) -> bool:
        """Check if session has been started."""
        return self.status not in {"not_started", "closed"}

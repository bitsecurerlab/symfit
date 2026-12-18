from __future__ import annotations

import os
from typing import Any


def _limit_environment() -> None:
    allowed = ("PATH", "PYTHONPATH", "TMPDIR", "DYNAMIQ_MCP_QEMU_USER_PATH",
               "DYNAMIQ_MCP_MAX_ADVANCE_TIMEOUT", "DYNAMIQ_API_LOG", "DYNAMIQ_RUN_ID",
               "DYNAMIQ_TASK_ID", "DYNAMIQ_INTERFACE_HASH")
    retained = {key: os.environ[key] for key in allowed if key in os.environ}
    os.environ.clear()
    os.environ.update(retained)


def main() -> int:
    _limit_environment()
    from dynamiq.backends.qemu_user_instrumented import QemuUserInstrumentedBackend
    from dynamiq.mcp_server import (
        InteractiveAnalysisMcpServer,
        _install_shutdown_hooks,
        _start_parent_watchdog,
        run_stdio,
    )
    from dynamiq.session import AnalysisSession, SessionConfig

    def new_session() -> AnalysisSession:
        return AnalysisSession(backend=QemuUserInstrumentedBackend(), config=SessionConfig())

    server = InteractiveAnalysisMcpServer(session_factory=new_session)
    _install_shutdown_hooks(server)
    _start_parent_watchdog(server)
    return run_stdio(server)


if __name__ == "__main__":
    raise SystemExit(main())

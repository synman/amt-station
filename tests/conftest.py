import logging

import pytest

import amt_gate
from host_guard import no_real_host  # noqa: F401 - on for every test


@pytest.fixture(autouse=True)
def _hermetic_amt_state(tmp_path_factory, monkeypatch):
    """Tool-set server settings (the IDE-R image root) and screenshots never touch the real ~/.amt-mcp
    or shot directory."""
    monkeypatch.setenv("AMT_STATE_DIR", str(tmp_path_factory.mktemp("amt-state")))
    # Fake sessions write screenshots; keep them out of the real shot directory.
    monkeypatch.setenv("AMT_SHOT_DIR", str(tmp_path_factory.mktemp("amt-shots")))
    # A deployed container sets the public base URL; tests opt in to handoffs explicitly.
    monkeypatch.delenv("AMT_PUBLIC_BASE_URL", raising=False)
    # The server's main() sets this one itself. Set and removed here, it goes back to what it was after every test.
    monkeypatch.setenv("AMT_TRANSPORT", "")
    monkeypatch.delenv("AMT_TRANSPORT")


@pytest.fixture(autouse=True)
def _logging_put_back(tmp_path_factory, monkeypatch):
    """A test that starts the server's logging leaves the next test on this worker nothing of it: not a level, a handler or a
    switch. No test reads the switch file of the server that runs on this machine."""
    monkeypatch.setenv("AMT_LOG_SWITCH", str(tmp_path_factory.mktemp("amt-log-switch") / "switch"))
    root = logging.getLogger()
    moved = [root, logging.getLogger("amt_mcp"), logging.getLogger("mcp.server.mcpserver.server")]
    levels, handlers = [logger.level for logger in moved], list(root.handlers)
    yield
    amt_gate._switch = None
    for logger, level in zip(moved, levels):
        logger.setLevel(level)
    root.handlers[:] = handlers

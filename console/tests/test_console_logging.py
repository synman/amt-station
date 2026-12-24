"""The console's log: its switch, one line per call to amt-mcp, and nothing private in either."""
import logging

import pytest

import mcp_client
import server
from console_fakes import BEARER, write_vault_cli


@pytest.fixture(autouse=True)
def _logs(monkeypatch, tmp_path):
    monkeypatch.setenv("AMT_CONSOLE_LOG_SWITCH", str(tmp_path / "switch"))
    root, package = logging.getLogger(), logging.getLogger("amt_console")
    levels, handlers = (root.level, package.level), list(root.handlers)
    yield
    server._switch = None
    root.setLevel(levels[0])
    package.setLevel(levels[1])
    root.handlers[:] = handlers


def test_a_running_console_follows_the_switch_on_its_next_request(console, tmp_path):
    server.start_logging()
    assert logging.getLogger("amt_console").level == logging.INFO
    (tmp_path / "switch").write_text("DEBUG\n")
    server._switch._next = 0              # a second has passed since the last look
    console.get("/login")
    assert logging.getLogger("amt_console.embed").isEnabledFor(logging.DEBUG)
    assert not logging.getLogger("httpcore").isEnabledFor(logging.INFO)
    (tmp_path / "switch").unlink()
    server._switch._next = 0
    console.get("/login")
    assert logging.getLogger("amt_console").level == logging.INFO


def test_a_call_to_amt_mcp_is_one_line_with_its_outcome_and_no_argument(fake_amt, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    client = mcp_client.Client(f"{fake_amt.base}/mcp", mcp_client.Vault(str(write_vault_cli(tmp_path))), 15)
    client.call("amt_logs", {"device": "my-server-1", "since": "planted-argument"})
    lines = [r.getMessage() for r in caplog.records if r.name == "amt_console.mcp_client"]
    assert sum("amt-mcp call tool=amt_logs outcome=" in line for line in lines) == 1, lines
    assert any(line.startswith("vault get key=") and line.endswith("exit=0") for line in lines), lines
    assert "planted-argument" not in caplog.text and BEARER not in caplog.text


def test_a_call_that_cannot_be_made_is_a_warning_with_its_code(tmp_path, caplog):
    client = mcp_client.Client("http://127.0.0.1:1/mcp", mcp_client.Vault(str(write_vault_cli(tmp_path))), 5)
    with pytest.raises(mcp_client.McpError):
        client.call("amt_devices", {"action": "list"})
    record = next(r for r in caplog.records if r.name == "amt_console.mcp_client" and "outcome=failed" in r.getMessage())
    assert record.levelno == logging.WARNING and "error=amt_mcp_unreachable:" in record.getMessage()

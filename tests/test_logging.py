"""The log: the switch on a running server, one line per tool call and per call to a device, and what
no line may hold. Every secret here is a planted fake, and the checks read the log at DEBUG."""
import asyncio
import json
import logging
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

import amt_fleet
import amt_gate
import amt_handoff
import amt_identity
import amt_kvm
import amt_mirror
import amt_redir
import amt_registry
import amt_serial
import amt_server
import amt_tools
import amt_upload
import amt_vault
import amt_write
import amt_wsman

ROOT = Path(__file__).resolve().parent.parent
DEV = amt_registry.get_device("my-server-1")
CANARY = "planted-value-5521"
TYPED = "planted typed text 8804"
REPLY = "<Envelope><Body><x>planted-answer-3307</x></Body></Envelope>"


@pytest.fixture(autouse=True)
def _logs(monkeypatch, tmp_path):
    """The real setup, on a switch file of the test's own. `conftest.py` puts the logging back afterwards."""
    monkeypatch.setenv("AMT_LOG_SWITCH", str(tmp_path / "switch"))
    monkeypatch.setenv(amt_gate.TRANSPORT_ENV, "stdio")


@pytest.fixture
def debug(caplog):
    caplog.set_level(logging.DEBUG)
    return caplog


def _ours(caplog) -> str:
    """This server's own lines. The test client's library writes its own, urls and all."""
    return "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("amt_mcp"))


def _server(fn):
    server = amt_gate.GatedMCPServer("t")
    server.tool(name="probe")(fn)
    return server


def _flip(path: Path, text: str | None) -> None:
    path.unlink(missing_ok=True) if text is None else path.write_text(text)
    amt_gate._switch._next = 0            # a second has passed since the last look


# --- the switch ------------------------------------------------------------------------------------

def test_a_running_server_goes_to_debug_and_back_on_its_next_call(tmp_path, caplog):
    amt_gate.start_logging()
    server = _server(lambda: "ok")
    asyncio.run(server.call_tool("probe", {}))
    assert "outcome=started" not in caplog.text
    _flip(tmp_path / "switch", "DEBUG\n")
    asyncio.run(server.call_tool("probe", {}))
    assert "tool=probe principal=stdio outcome=started" in caplog.text
    caplog.clear()
    _flip(tmp_path / "switch", None)
    asyncio.run(server.call_tool("probe", {}))
    assert "outcome=started" not in caplog.text and "outcome=ok" in caplog.text


def test_an_http_request_follows_the_switch_too(tmp_path):
    amt_gate.start_logging()
    _flip(tmp_path / "switch", "DEBUG\n")

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 204, "headers": []})

    async def sent(message):
        pass

    asyncio.run(amt_gate.BearerContextMiddleware(app)({"type": "http", "path": "/", "method": "GET", "headers": []}, None, sent))
    assert logging.getLogger("amt_mcp").level == logging.DEBUG


def test_the_level_moves_this_server_and_no_library(tmp_path):
    amt_gate.start_logging()
    _flip(tmp_path / "switch", "DEBUG\n")
    amt_gate.check_log_switch()
    assert logging.getLogger("amt_mcp.wsman").isEnabledFor(logging.DEBUG)
    assert not logging.getLogger("httpcore").isEnabledFor(logging.INFO)


def test_a_real_stdio_server_logs_to_stderr_once_and_leaves_stdout_to_the_protocol():
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "amt_get_skill", "arguments": {}}}
    lines = [init, {"jsonrpc": "2.0", "method": "notifications/initialized"}, call]
    child = subprocess.Popen([sys.executable, str(ROOT / "amt_server.py"), "--transport", "stdio"], cwd=ROOT, text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for line in lines:
            child.stdin.write(json.dumps(line) + "\n")
        child.stdin.flush()
        answers = [json.loads(child.stdout.readline()) for _ in range(2)]
        out, err = child.communicate(timeout=60)
    finally:
        child.kill()
    assert [a["id"] for a in answers] == [1, 2] and out == ""
    lines = [line for line in err.splitlines() if "tool=amt_get_skill principal=stdio outcome=ok" in line]
    assert len(lines) == 1, err
    assert re.match(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ INFO amt_mcp\.calls pid=\d+ tool=", lines[0]), "the time and the level are in the line"


# --- one line per tool call --------------------------------------------------------------------------

def test_a_failed_call_names_the_error_type_and_never_its_text(debug):
    def probe(text: str) -> str:
        raise ValueError(f"refused: {text}")

    with pytest.raises(Exception):
        asyncio.run(_server(probe).call_tool("probe", {"text": TYPED}))
    line = next(r.getMessage() for r in debug.records if "outcome=failed" in r.getMessage())
    assert line.startswith("tool=probe principal=stdio outcome=failed ms=") and line.endswith("error=ValueError")
    assert TYPED not in debug.text


def test_a_cancelled_call_is_logged_as_cancelled(debug):
    async def probe() -> str:
        await asyncio.sleep(30)

    async def drive():
        task = asyncio.create_task(_server(probe).call_tool("probe", {}))
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(drive())
    assert "tool=probe principal=stdio outcome=cancelled" in debug.text


def test_a_resource_read_is_logged_and_a_refused_one_too(debug, monkeypatch):
    asyncio.run(amt_server.mcp.read_resource("skill://power-and-boot/SKILL.md"))
    assert "resource read principal=stdio" in debug.text
    monkeypatch.setenv(amt_gate.TRANSPORT_ENV, "http")
    with pytest.raises(Exception):
        asyncio.run(amt_server.mcp.read_resource("skill://power-and-boot/SKILL.md"))
    assert "resource read refused" in debug.text


# --- one line per call to a device ---------------------------------------------------------------------

def _envelope():
    return amt_wsman.envelope(amt_wsman.A_GET, amt_wsman.NS["CIM_"] + "CIM_Chassis", f"<p>{TYPED}</p>")


@pytest.mark.parametrize("answer,outcome", [(REPLY, "ok"), (REPLY.replace("<x>", "<h:LastFaultCode>0</h:LastFaultCode><x>"), "ok"), (REPLY.replace("Body", "Fault"), "fault")])
def test_a_wsman_call_names_the_device_operation_class_and_outcome(debug, monkeypatch, answer, outcome):
    monkeypatch.setattr(amt_wsman, "_exchange", lambda *a: (200, None, answer))
    amt_wsman.transport(DEV, _envelope(), CANARY)
    assert f"wsman device=my-server-1 operation=Get class=CIM_Chassis outcome={outcome} ms=" in debug.text
    for planted in (CANARY, TYPED, "planted-answer-3307"):
        assert planted not in debug.text


def test_a_failed_wsman_call_is_a_warning_with_its_code(debug, monkeypatch):
    def refused(*a):
        raise ConnectionRefusedError

    monkeypatch.setattr(amt_wsman, "_exchange", refused)
    with pytest.raises(amt_wsman.WsmanError):
        amt_wsman.transport(DEV, _envelope(), CANARY)
    record = next(r for r in debug.records if r.name == "amt_mcp.wsman")
    assert record.levelno == logging.WARNING and "error=wsman_unreachable:ConnectionRefusedError" in record.getMessage()


@pytest.mark.parametrize("make", [lambda: amt_tools._pinned_kvm_session(DEV, CANARY),
                                  lambda: amt_redir.pinned(amt_redir.SolSession, DEV, CANARY)])
def test_a_redirection_session_logs_its_connect_failure_and_close(debug, monkeypatch, make):
    pin = {"value": DEV.tls_leaf_sha256}

    def connect(self):
        self.cert_fp, self.s = pin["value"], socket.socket()

    monkeypatch.setattr(amt_kvm.KvmSession, "connect", connect)
    session = make()
    session.connect()
    with pytest.raises(amt_kvm.AmtError):
        session._fail("auth_failed_status_1")
    session.close()
    for line in ("redirection connect device=my-server-1 session=", "outcome=ok ms=",
                 "redirection failed device=my-server-1 reason=auth_failed_status_1", "redirection closed device=my-server-1"):
        assert line in debug.text
    pin["value"] = "0" * 64
    with pytest.raises(amt_kvm.AmtError):
        make().connect()
    assert "refused device=my-server-1 reason=tls_pin" in debug.text

    def dead(self):
        raise TimeoutError

    monkeypatch.setattr(amt_kvm.KvmSession, "connect", dead)
    with pytest.raises(TimeoutError):
        make().connect()
    assert "outcome=failed" in debug.text and "error=TimeoutError" in debug.text
    assert CANARY not in debug.text


def test_a_pin_read_is_logged(debug, monkeypatch):
    def refused(*a, **k):
        raise ConnectionRefusedError

    monkeypatch.setattr(socket, "create_connection", refused)
    with pytest.raises(OSError):
        amt_fleet.presented_pin("198.51.100.26", 16993)
    assert "tls pin read host=198.51.100.26 port=16993" in debug.text


# --- what no line may hold ------------------------------------------------------------------------------

@pytest.fixture
def vault(monkeypatch, tmp_path):
    cli = tmp_path / "cli.py"
    cli.write_text(f"import sys\nsys.stdin.read() if sys.argv[1] == 'set' else None\nprint({CANARY!r})\n"
                   "sys.exit(sys.argv[2] == 'gone' if len(sys.argv) > 2 else 0)\n")
    monkeypatch.setattr(amt_vault, "SECRETS", cli)


def test_a_vault_call_logs_the_entry_and_never_the_value(debug, vault):
    assert amt_vault.get_secret("my-server-1-amt") == CANARY
    amt_vault.set_secret("my-server-1-os", TYPED, "n", "2030-01-01")
    amt_vault.vault_entries()
    amt_vault.delete_secret("old-entry")
    with pytest.raises(amt_vault.VaultError):
        amt_vault.get_secret("gone")
    for line in ("vault get key=my-server-1-amt outcome=ok", "vault set key=my-server-1-os outcome=ok",
                 "vault list key=* outcome=ok", "vault delete key=old-entry outcome=ok", "vault get key=gone outcome=exit_1"):
        assert line in debug.text
    assert CANARY not in debug.text and TYPED not in debug.text


def test_a_one_time_url_never_reaches_the_log(debug, vault, monkeypatch, tmp_path):
    monkeypatch.setenv("AMT_PUBLIC_BASE_URL", "https://amt.example.com")
    shot = tmp_path / "shot.png"
    shot.write_bytes(b"png")
    monkeypatch.setenv(amt_gate.TRANSPORT_ENV, "http")
    client = TestClient(amt_server.build_http_app(amt_server.mcp), base_url="http://127.0.0.1:8765")
    down = amt_handoff.offer(shot)["url"]
    up = amt_upload.offer(tmp_path / "a.iso", 3, None, lambda: None)["url"]
    take = amt_upload.intake_offer("my-server-1-amt")["url"]
    path = lambda url: "/" + url.split("/", 3)[3]
    assert client.get(path(down)).status_code == 200
    assert client.get(path(down)).status_code == 404
    assert client.put(path(up), content=b"iso").status_code == 201
    assert client.put(path(take), content=TYPED.encode()).status_code == 201
    assert client.put(path(take), content=TYPED.encode()).status_code == 404
    assert client.get("/planted-path-1").status_code == 404
    lines = _ours(debug)
    for line in ("route=handoffs status=200", "route=uploads status=201", "route=intake status=201", "route=other status=404",
                 "handoff fetched name=shot.png", "upload done name=a.iso bytes=3", "intake stored name=my-server-1-amt",
                 "intake refused status=404"):
        assert line in lines
    for planted in (*(url.rsplit("/", 1)[1] for url in (down, up, take)), TYPED, "planted-path-1"):
        assert planted not in lines


def test_an_image_download_logs_the_host_and_never_the_query(debug, monkeypatch, tmp_path):
    def refused(*a, **k):
        raise OSError("planted-reason")

    monkeypatch.setattr(amt_write.urllib.request, "urlopen", refused)
    fetch = amt_write._Fetch("https://user:planted-pw@images.example.com/a.iso?sig=planted-sig", tmp_path / "a.iso", None)
    fetch.run()
    assert "image download started name=a.iso host=images.example.com" in debug.text
    assert "image download failed name=a.iso" in debug.text
    assert "planted" not in debug.text


class _Sol:
    """A serial session that echoes what is typed, as a host does."""

    def __init__(self):
        self.rx, self.last_keepalive = bytearray(), time.time()

    def open_session(self, timeout=None): pass
    def close(self): pass

    def pump_once(self, deadline):
        time.sleep(0.002)

    def send_text(self, data):
        self.rx += data


def test_a_serial_stream_and_its_typed_input_never_reach_the_log(debug, monkeypatch):
    import http.client

    monkeypatch.setattr(amt_redir, "pinned", lambda *a: _Sol())
    monkeypatch.setattr(amt_vault, "get_secret", lambda key: CANARY)
    out = amt_serial.start(port=0)
    try:
        term = amt_serial._TERMS["my-server-1"]
        url = next(u for u in out["control_urls"] if "127.0.0.1" in u)
        host, path = url.split("/", 3)[2:]
        for route, body, status in (("input", json.dumps({"data": TYPED}), 200), ("input", json.dumps({"data": "x" * 5000}), 413)):
            conn = http.client.HTTPConnection(host, timeout=10)
            conn.request("POST", f"/{path}{route}", body=body, headers={"Content-Type": "application/json"})
            assert conn.getresponse().status == status
            conn.close()
        end = time.time() + 5
        while TYPED.encode() not in bytes(term.buf) and time.time() < end:
            time.sleep(0.01)
        assert TYPED.encode() in bytes(term.buf), "the host's echo went through the terminal"
    finally:
        amt_serial.stop("my-server-1")
    assert f"serial terminal closed device=my-server-1 bytes={len(TYPED)}" in debug.text
    assert "viewer request refused kind=serial method=POST status=413" in debug.text
    assert TYPED not in debug.text and CANARY not in debug.text
    assert path.strip("/").split("/")[1] not in debug.text, "the viewer's token is its only key"


def test_a_viewer_that_hangs_up_is_a_line_and_not_a_traceback(debug, capsys):
    server = amt_mirror._Server(("127.0.0.1", 0), amt_mirror._Handler)
    try:
        for error in (ConnectionResetError("planted"), RuntimeError("planted")):
            try:
                raise error
            except Exception:
                server.handle_error(None, ("127.0.0.1", 1))
    finally:
        server.server_close()
    levels = [(r.levelno, r.getMessage()) for r in debug.records if r.name == "amt_mcp.mirror"]
    assert levels == [(logging.DEBUG, "viewer request broke off error=ConnectionResetError"),
                      (logging.WARNING, "viewer request broke off error=RuntimeError")]
    assert capsys.readouterr().err == ""


# --- the guard under the suite ---------------------------------------------------------------------------

def test_the_suite_cannot_reach_another_host():
    import host_guard

    for call in (lambda: socket.create_connection(("198.51.100.26", 16993), timeout=1),
                 lambda: socket.socket().connect_ex(("host.example.com", 443))):
        with pytest.raises(OSError, match="refused by the test guard"):
            call()
    assert len(host_guard.refused) == 2
    host_guard.refused.clear()       # this test meant to try
    assert amt_vault.SECRETS is None, "no real vault CLI is named inside a test run"


def test_every_module_logs_under_the_name_one_switch_line_moves():
    data_only = {"amt_parity.py"}        # a table of what is covered: it does nothing at run time
    engine = {"amt_kvm.py"}              # changed only with a test against a real host; amt_session_log logs for it
    for path in sorted(ROOT.glob("amt_*.py")):
        text = path.read_text()
        if path.name in data_only | engine | {"amt_log_switch.py"}:
            continue
        assert f'logging.getLogger("amt_mcp.{path.stem.removeprefix("amt_")}")' in text, path.name


def test_a_viewer_answer_with_no_status_number_is_a_line_and_never_an_error(caplog):
    """http.server's own default code is "-". A log line that raised here would cost the viewer its answer."""
    handler = amt_mirror._Handler.__new__(amt_mirror._Handler)
    with caplog.at_level(logging.INFO, logger="amt_mcp"):
        handler.log_request()
    assert [r.getMessage() for r in caplog.records] == ["viewer request answered kind=none method=- status=0"]

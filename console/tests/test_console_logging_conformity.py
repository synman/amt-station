"""The logging the management console owes, proven on a running console. Fitted from the testing kit's template.

The static block, for both programs, is in `tests/test_logging_conformity.py`, and the kit's three files are beside it.
A red here is fixed in the product.
"""

from __future__ import annotations

import functools
import http.client
import os
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

import pytest

import log_checks
import server
from console_fakes import free_port

ROOT = Path(server.__file__).resolve().parent.parent      # the shared log switch sits here; the image copies it in beside the console
PACKAGE = "amt_console"
SWITCH_SETTING = "AMT_CONSOLE_LOG_SWITCH"
# Libraries a switch line may move, as the product's own Switch(..., libraries=...) lists them.
LISTED_LIBRARIES: tuple[str, ...] = ()


# --- content: real requests to a signed-in console, no switch -------------------------------------


@pytest.fixture
def logging_set_up(tmp_path, monkeypatch, signed_in, fake_amt, authn):
    """The project's own setup on a fresh root logger, so lines are read as its handlers render them."""
    monkeypatch.setenv(SWITCH_SETTING, str(tmp_path / "switch"))  # no test reads a live switch
    with log_checks.fresh_root():
        server.start_logging()
        yield functools.partial(_operation, signed_in, fake_amt, authn)


def test_no_secret_or_message_text_reaches_a_line_at_debug(logging_set_up):
    log_checks.no_canary(logging_set_up, PACKAGE)


def test_no_single_argument_reaches_a_line_at_debug(logging_set_up):
    run, names, others = _arguments(logging_set_up)
    log_checks.no_argument_reaches_a_line(run, names, PACKAGE, others=others, refused=("tool",))


def test_no_secret_reaches_stderr_when_a_line_cannot_be_written(logging_set_up):
    log_checks.no_canary_on_sink_failure(logging_set_up, logger_name=PACKAGE)


def test_an_input_cannot_forge_a_log_line(logging_set_up):
    log_checks.one_record_per_input(lambda text: logging_set_up((text,) * 4), PACKAGE)


def test_a_full_disk_does_not_fail_the_operation(logging_set_up):
    log_checks.survives_broken_sink(lambda: logging_set_up(("a", "b", "c", "d")), PACKAGE)


# --- switch: the level flip on the real switch ----------------------------------------------------


@pytest.fixture
def switch(tmp_path, monkeypatch, console):
    """The project's own switch, pointed at a file in tmp_path. Yields (re-read call, file, advance, clock, one request)."""
    path = tmp_path / "switch"
    monkeypatch.setenv(SWITCH_SETTING, str(path))
    with log_checks.fresh_root():
        check, advance, clock = _fit_switch(path)
        yield check, path, advance, clock, functools.partial(console.get, "/login")


def test_debug_flips_on_and_off_with_no_restart(switch):
    check, path, _advance, _clock, request = switch
    log_checks.flips_without_restart(check, path, PACKAGE, poke=request)


def test_a_running_process_flips_from_outside(tmp_path):
    path = tmp_path / "switch"
    start, poke = _child(path)
    log_checks.flips_in_a_child(start, poke, path)


def test_no_switch_value_silences_a_warning_or_an_error(switch):
    check, path, _advance, _clock, _request = switch
    log_checks.never_silences_errors(check, path, PACKAGE)


def test_a_bare_switch_line_stays_in_the_package(switch):
    check, path, _advance, _clock, _request = switch
    log_checks.bare_debug_stays_in_the_package(check, path, PACKAGE)


def test_a_switch_line_cannot_move_a_library_the_product_did_not_list(switch):
    check, path, _advance, _clock, _request = switch
    log_checks.refuses_an_unlisted_logger(check, path, PACKAGE, LISTED_LIBRARIES)


def test_a_raised_level_reverts_by_itself(switch):
    check, path, advance, clock, _request = switch
    log_checks.reverts_by_itself(check, path, advance, PACKAGE, clock=clock)


# --- fitted to the console ------------------------------------------------------------------------


def _call(console, fake_amt, tool: str, selectors: str, class_name: str, device: str, query: str, answer: str):
    """One tool call through the console, and the same page address with a query. amt-mcp answers with an error that quotes `answer`."""
    fake_amt.results["amt_wsman_get"] = lambda _: {"content": [{"type": "text", "text": answer}], "isError": True}
    arguments = {"class_name": class_name, "selectors": {"InstanceID": selectors}, "device": device}
    reply = console.post(f"/api/call?q={urllib.parse.quote(query)}", {"tool": tool, "arguments": arguments})
    if reply.status != 200:
        raise RuntimeError(f"the console refused the call: {reply.status}")


def _operation(console, fake_amt, authn, inputs):
    secret, password, address, message = inputs
    _call(console, fake_amt, "amt_wsman_get", secret, message, address, password, message)
    console.post("/auth/enroll/options", {"code": secret, "name": message})       # refused: no code is waiting
    signed = authn.assert_(console.post("/auth/signin/options").json())
    unknown = console.post("/auth/signin/verify", {**signed, "id": message, "userHandle": secret})
    assert unknown.json()["error"] == "passkey_not_enrolled", unknown.text        # the refusal that logs, not an earlier one


def _arguments(operation):
    names = ["tool", "selectors", "class_name", "device", "query", "answer"]
    return functools.partial(_call, *operation.args[:2]), names, {"tool": "amt_wsman_get", "device": "my-server-1"}


def _fit_switch(switch_file: Path):
    moved = [0.0]
    switch = server.start_logging()
    switch.clock = lambda: time.time() + moved[0]

    def check():
        switch._next = 0            # a second has passed since the last look
        server.check_log_switch()

    def advance(seconds):
        moved[0] += seconds

    return check, advance, switch.clock


def _child(switch_file: Path):
    """The console run as its own process, with no amt-mcp and no vault behind it. Each poke is one page request."""
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("AMT_")}
    env |= {"PYTHONPATH": str(ROOT), SWITCH_SETTING: str(switch_file), "AMT_CONSOLE_ORIGIN": f"http://127.0.0.1:{port}", "AMT_CONSOLE_RP_ID": "127.0.0.1",
            "AMT_CONSOLE_DATA": str(switch_file.parent / "data"), "AMT_CONSOLE_MCP_URL": "http://127.0.0.1:1/mcp",
            "AMT_CONSOLE_SECRETS_CLI": str(switch_file.parent / "no-vault"), "AMT_CONSOLE_BIND": "127.0.0.1", "AMT_CONSOLE_PORT": str(port)}

    def start():
        return subprocess.Popen([sys.executable, str(Path(server.__file__))], env=env, text=True, start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def poke():
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request("GET", "/login")
            connection.getresponse().read()
        except ConnectionRefusedError:      # not listening yet: the next poke finds it
            pass
        finally:
            connection.close()

    return start, poke

"""The logging both programs of this repository owe, proven on the real code. Fitted from the testing kit's template.

`log_reader.py`, `log_checks.py` and `log_bounds.py` beside this file are the kit's, copied whole: change them there, never here.
The static block reads the whole repository. The other blocks run amt-mcp. The console's are in
`console/tests/test_console_logging_conformity.py`.

A red here is fixed in the product. An exemption names its reason on the same line, and `test_every_allowance_is_still_true` turns red
when the exemption stops being true.
"""

from __future__ import annotations

import ast
import asyncio
import http.client
import inspect
import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp import Client

import amt_gate
import amt_mirror
import amt_registry
import amt_server
import amt_vault
import amt_wsman
import log_bounds
import log_checks
import log_reader

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "amt_mcp"
LEVEL_SETTING = "AMT_LOG_LEVEL"
SWITCH_SETTING = "AMT_LOG_SWITCH"
CONSOLE_SETTINGS = ("AMT_CONSOLE_LOG_LEVEL", "AMT_CONSOLE_LOG_SWITCH")
ENTRY_DECORATORS: frozenset[str] = frozenset()
LOGGED_DECORATORS: frozenset[str] = frozenset()
# Libraries a switch line may move, as the product's own Switch(..., libraries=...) lists them.
LISTED_LIBRARIES: tuple[str, ...] = ()
# The calls that register an entry, such as "add_tool".
REGISTRARS: frozenset[str] = frozenset()
# The call that installs the logging wrapper, such as "add_middleware", and a name among its arguments.
# The argument, or the installing function, is one of LOGGING_WRAPPERS or the install covers nothing.
INSTALL = ""
INSTALL_ARGUMENT = ""
# The functions or classes that write the line of each call they wrap.
LOGGING_WRAPPERS = frozenset({"call_tool"})
# The project's own helpers that write a line for their caller, such as "log_event".
LINE_WRITERS: frozenset[str] = frozenset()
# The project's own helpers, functions or classes, that cap a log file, such as "BoundedFile".
BOUNDING_HELPERS: frozenset[str] = frozenset()
# "helper target" for a helper that is not handed its file, such as "bound LOG_PATH": the target as
# the code writes it, a module name, `self.x` or a call of the module's own.
CAPPED_BY_CALL: frozenset[str] = frozenset()

# Each allowance table is keyed "path:line name" or "path name", where name is the function, so that
# a key outlives a moved line. A finding with no name is keyed "path:line" or "path function".
# Files that may hold no logger. path: reason.
NO_LOGGER_NEEDED: dict[str, str] = {
    "amt_kvm.py": "the vendored engine keeps its notes in memory: LoggedSession in amt_session_log.py logs connect, failure and close around it",
    "amt_parity.py": "tables and pure functions: it reaches nothing outside",
    "console/make_theme.py": "a tool run by hand: what it prints is its output",
    "deploy/amt_admin.py": "a tool run by hand: what it prints is its output",
    "deploy/verify_endpoint.py": "a tool run by hand: what it prints is its output",
    "design/check_mockups.py": "a tool run by hand: what it prints is its output",
    "design/make_tokens.py": "a tool run by hand: what it prints is its output",
    "hooks/version_bump_gate.py": "a git hook: what it prints is its answer to git",
}
# Writes to stdout. path, or "path function": reason. A CLI's own output and a stdio transport's
# protocol write are the usual ones.
PRINTS_TO_STDOUT: dict[str, str] = {
    "console/make_theme.py": "a tool run by hand: what it prints is its output",
    "deploy/amt_admin.py": "a tool run by hand: what it prints is its output",
    "deploy/verify_endpoint.py": "a tool run by hand: what it prints is its output",
    "deploy/wsman_class_probe.py": "a tool run by hand: what it prints is its output",
    "design/check_mockups.py": "a tool run by hand: what it prints is its output",
    "design/make_tokens.py": "a tool run by hand: what it prints is its output",
    "hooks/version_bump_gate.py": "a git hook: what it prints is its answer to git",
}
# Loggers cut off from the process's handlers, such as one with its own handler.
PROPAGATE_OFF: dict[str, str] = {}
# Entry points with no line. " #2" after the name for the second of that name in a file.
UNLOGGED_ENTRIES: dict[str, str] = {
    "console/make_theme.py __main__": "a tool run by hand: what it prints is its output",
    "deploy/amt_admin.py __main__": "a tool run by hand: what it prints is its output",
    "deploy/verify_endpoint.py __main__": "a tool run by hand: what it prints is its output",
    "design/check_mockups.py __main__": "a tool run by hand: what it prints is its output",
    "design/make_tokens.py __main__": "a tool run by hand: what it prints is its output",
    "hooks/version_bump_gate.py __main__": "a git hook: it prints its answer",
    "amt_mirror.py do_GET": "test_every_answer_of_the_viewer_writes_a_line reads the line of each answer",
    "amt_mirror.py do_POST": "test_every_answer_of_the_viewer_writes_a_line reads the line of each answer",
    "console/server.py do_GET": "http.server calls log_request for every answer, and log_request writes the line",
    "console/server.py do_POST": "http.server calls log_request for every answer, and log_request writes the line",
    "console/server.py do_OPTIONS": "http.server calls log_request for every answer, and log_request writes the line",
}
# Handlers that swallow an error with no line. " #2" for the second in one function.
SILENT_BY_DESIGN: dict[str, str] = {
    "amt_captures.py _plain_dir": "the answer is no",
    "amt_handoff.py _dir": "the first handoff makes the folder",
    "amt_kvm.py close": "the socket is gone either way, and LoggedSession logs the close",
    "amt_kvm.py _pump": "nothing to read before the deadline",
    "amt_kvm.py kvm_feed": "counted in rle_errors and noted in the session's own log",
    "amt_mirror.py do_GET": "answered 502, and _send logs it",
    "amt_mirror.py _body": "answered 411, and _send logs it",
    "amt_mirror.py _body #2": "answered 400, and _send logs it",
    "amt_mirror.py _action": "answered 409, and _send logs it",
    "amt_mirror.py _input": "answered 400, and _send logs it",
    "amt_mirror.py _input #2": "answered 400, and _send logs it, never the input",
    "amt_redir.py pump_once": "nothing to read in this wait",
    "amt_redir.py pump_once #2": "_fail logs it and raises",
    "amt_serial.py _end_recording": "the line that ends the recording names it",
    "amt_serial.py _end_recording #2": "the line that ends the recording names it",
    "amt_serial.py handle_post": "answered 409, and _send logs it, never the input",
    "amt_serial.py _events": "a bad resume point starts at the beginning",
    "amt_tools.py _private_shot_dir": "the first run makes the folder",
    "amt_tools.py _safe_hex": "the caller counts the record as undecodable",
    "amt_tools.py _ocr_tesseract": "a header or a torn row holds no text",
    "amt_write.py _load_settings": "no tool has set anything yet",
    "amt_write.py _busy_reason": "nothing there yet",
    "amt_write.py _busy_reason #2": "the mount closed it meanwhile",
    "console/auth.py _read_json": "nothing stored yet",
    "console/embed.py mask": "an image or a font holds no url",
    "console/embed.py pump": "the browser is slow: wait for room",
    "console/embed.py pump #2": "the reader stops on its own check",
    "console/embed.py relay": "nothing new: look whether the browser is still there",
    "console/embed.py client_closed": "a dead socket is the answer yes",
    "console/mcp_client.py _rpc_message": "with no message left the caller gets amt_mcp_bad_response",
    "console/mcp_client.py _json_value": "plain text is a normal answer",
    "console/power.py read_offered": "the client logged it",
    "console/server.py _cookie": "no session: log_request shows the refusal",
    "console/server.py _body": "log_request shows the 411",
    "console/server.py _body #2": "log_request shows the 400",
    "console/server.py _embed_state": "log_request shows the status",
    "console/server.py _embed": "log_request shows the 411",
    "console/server.py _embed #2": "log_request shows the status",
    "console/server.py _embed #3": "the line after it names the error",
    "console/server.py _server_api": "the client logged it",
    "console/server.py _image_upload": "log_request shows the 411",
    "console/server.py _identity_intake": "log_request shows the 411",
    "deploy/verify_endpoint.py request": "a tool run by hand: what it prints is its output",
    "deploy/verify_endpoint.py main": "a tool run by hand: what it prints is its output",
    "deploy/wsman_class_probe.py <module>": "a tool run by hand: what it prints is its output",
    "deploy/wsman_class_probe.py <module> #2": "a tool run by hand: what it prints is its output",
    "deploy/wsman_class_probe.py <module> #3": "a tool run by hand: what it prints is its output",
    "hooks/version_bump_gate.py gate": "it prints the refusal",
    "hooks/version_bump_gate.py _is_ours": "a hook it cannot read is not its own",
    "hooks/version_bump_gate.py install": "it prints the refusal",
}
# Functions that leave the process with no line. " #2" for the second of that name.
QUIET_OUTSIDE_CALLS: dict[str, str] = {
    "amt_kvm.py connect": "LoggedSession logs each connect with its outcome",
    "amt_wsman.py _exchange": "transport writes one line for each call it makes",
    "deploy/amt_admin.py _cli": "a tool run by hand: what it prints is its output",
    "deploy/amt_admin.py _nas": "a tool run by hand: what it prints is its output",
    "deploy/verify_endpoint.py request": "a tool run by hand: what it prints is its output",
    "hooks/version_bump_gate.py _git": "a git hook: it prints its answer",
}
# The places that set logging up, when the project has more than one program: the program each sets up.
SETUPS: dict[str, str] = {}
# Files appended to with no helper, keyed "path target", the target as the code writes it. The reason
# says what bounds the file, such as the shipped rotation config.
APPENDS_ALLOWED: dict[str, str] = {
    "amt_mirror.py path": "a screen recording the operator starts and stops, not a log",
    "amt_mirror.py path.with_suffix('.times')": "the frame times of that recording, not a log",
    "design/check_mockups.py tmp": "one line planted in a temp copy that the next line removes",
}

FILES = log_reader.python_files(ROOT)
# The switch's own handler, wherever the product keeps its copy.
SILENT_BY_DESIGN.update(
    {f"{f} handleError": "its line could not be written, so its report is all there is"
     for f in FILES if f.endswith("log_switch.py")}
)


def _tree(name: str) -> ast.Module:
    return log_reader._tree(ROOT, name)


def _keys(item: str) -> tuple[str, str, str]:
    """The finding, its place and its "path name": the spellings an allowance may use, the whole file left out."""
    where, _, function = item.partition(" ")
    path, _, line = where.rpartition(":")
    if not line.isdigit():  # a finding about the whole file has no line
        return item, where, where
    if not function:
        holders = [f for f in log_reader._functions(_tree(path)) if f.lineno <= int(line) <= f.end_lineno]
        function = max(holders, key=lambda f: f.lineno).name if holders else "<module>"
    return item, where, f"{path} {function}"


def _spellings(found: list[str], counted: bool) -> list[tuple[str, set[str]]]:
    """Each finding with its keys. With `counted`, the second finding of one name in a file is
    "path name #2", so one allowance never covers both."""
    out, seen = [], {}
    for item in found:
        item_, where, name = _keys(item)
        seen[name] = seen.get(name, 0) + 1
        if counted and seen[name] > 1:
            name = f"{name} #{seen[name]}"
        out.append((item, {item_, where, name}))
    return out


def _beyond(found: list[str], allowed: dict[str, str], counted: bool = False) -> list[str]:
    return [item for item, keys in _spellings(found, counted) if not (keys | {item.split(":")[0]}) & set(allowed)]


def _stale(allowed: dict[str, str], *found: list[str], whole_file: bool = False, counted: bool = False) -> list[str]:
    """The keys of `allowed` that name none of the findings. Each list is counted on its own."""
    keys = {key for one in found for _, spelled in _spellings(one, counted) for key in spelled}
    if whole_file:
        keys |= {item.split(":")[0] for one in found for item in one}
    return sorted(set(allowed) - keys)


def _install_is_named() -> bool:
    return log_reader.install_names_wrapper(ROOT, FILES, INSTALL, INSTALL_ARGUMENT, LOGGING_WRAPPERS)


def _covered() -> list[str]:
    """The entries the wrapper installed by a call logs for."""
    if not INSTALL or not _install_is_named():
        return []
    return log_reader.covered_by_install(ROOT, FILES, ENTRY_DECORATORS, INSTALL, INSTALL_ARGUMENT)


def _unlogged_decorated() -> list[str]:
    found = log_reader.unlogged_entries(ROOT, FILES, ENTRY_DECORATORS, LOGGED_DECORATORS, line_writers=LINE_WRITERS)
    return [item for item in found if item not in _covered()]


def _unlogged_registered() -> list[str]:
    return log_reader.unlogged_registered(ROOT, FILES, REGISTRARS, LOGGING_WRAPPERS, line_writers=LINE_WRITERS)


def _unlogged_entries() -> list[list[str]]:
    """Every entry with no line, one list for each form, as its own test reads it."""
    return [
        _unlogged_decorated(),
        log_reader.unlogged_mains(ROOT, FILES, line_writers=LINE_WRITERS),
        _unlogged_registered(),
        log_reader.unlogged_http_handlers(ROOT, FILES, LOGGED_DECORATORS, line_writers=LINE_WRITERS),
    ]


def _outside_calls() -> list[str]:
    return log_reader.unlogged_outside_calls(ROOT, FILES, LOGGED_DECORATORS, line_writers=LINE_WRITERS)


def _quiet_named() -> list[str]:
    """The named line writers, wrappers and logged decorators that write no line, or are not in the project.

    A line writer writes on every call that succeeds. A wrapper or a logged decorator writes on every
    call of what it wraps, not only while it wraps. Every definition of a name must do so.
    """
    return log_reader.quiet_named(ROOT, FILES, LINE_WRITERS, LOGGING_WRAPPERS | LOGGED_DECORATORS)


def _sinks(allowed: frozenset[str]) -> list[str]:
    return log_reader.unbounded_sinks(ROOT, FILES, bounded_by=BOUNDING_HELPERS, allowed=allowed,
                                      capped_by_call=CAPPED_BY_CALL)  # fmt: skip


# >>> static
# --- static: read from disk ---------------------------------------------------------------------


def test_the_reader_saw_the_project():
    """A scan that read nothing passes everything."""
    assert FILES, "no product file was read"
    assert any(log_reader._functions(_tree(f)) for f in FILES), "no function was read in any product file"


def test_the_product_logs_at_all():
    assert any(log_reader.log_calls(_tree(f), LINE_WRITERS) for f in FILES), "no log call in the project"


def test_every_module_has_a_logger():
    found = log_reader.modules_without_logger(ROOT, FILES, line_writers=LINE_WRITERS)
    assert _beyond(found, NO_LOGGER_NEEDED) == []


def test_no_log_call_builds_its_message_early():
    """An f-string, `%`, `+` or `.format` in a log call is paid even when the level is off."""
    assert log_reader.eager_log_calls(ROOT, FILES) == []


def test_nothing_prints_to_stdout():
    assert _beyond(log_reader.prints(ROOT, FILES), PRINTS_TO_STDOUT) == []


def test_nothing_turns_logging_off():
    assert log_reader.disable_calls(ROOT, FILES) == []
    assert _beyond(log_reader.propagate_off(ROOT, FILES), PROPAGATE_OFF) == []


# No decorator marks an entry: `register_tools` registers each tool by a call.


# >>> entry: programs
# A program entry: an `if __name__ == "__main__":` guard.
def test_every_program_writes_a_line():
    assert log_reader.main_programs(ROOT, FILES), "no __main__ guard was found"
    found = log_reader.unlogged_mains(ROOT, FILES, line_writers=LINE_WRITERS)
    assert _beyond(found, UNLOGGED_ENTRIES, counted=True) == []


# <<< entry: programs


def test_every_tool_goes_through_the_dispatch_that_writes_its_line():
    """`call_tool` of the gated server is the one wrapper. `_quiet_named` holds it to a line on each call."""
    assert type(amt_server.mcp).call_tool is amt_gate.GatedMCPServer.call_tool
    assert len(asyncio.run(amt_server.mcp.list_tools())) >= 24


# `server.tool(...)(fn)` hands the function to a second call, which the reader cannot follow. The dispatch test below covers the tools.


# The wrapper is a method, not an install: see the dispatch test below.


# >>> entry: http
# A server class with `do_GET` and like methods.
def test_every_http_handler_writes_a_line():
    assert log_reader.http_handlers(ROOT, FILES), "no HTTP handler method was found"
    found = log_reader.unlogged_http_handlers(ROOT, FILES, LOGGED_DECORATORS, line_writers=LINE_WRITERS)
    assert _beyond(found, UNLOGGED_ENTRIES, counted=True) == []


# <<< entry: http


def test_each_named_line_writer_and_wrapper_writes_a_line():
    assert _quiet_named() == []


def test_no_error_is_swallowed_without_a_line():
    found = log_reader.unlogged_handlers(ROOT, FILES, line_writers=LINE_WRITERS)
    assert _beyond(found, SILENT_BY_DESIGN, counted=True) == []


def test_every_call_out_of_the_process_writes_a_line():
    assert _beyond(_outside_calls(), QUIET_OUTSIDE_CALLS, counted=True) == []


def test_logging_is_set_up_once_in_each_program():
    """One setup needs no allowance. With more, SETUPS names the program of each, one setup apiece."""
    found = log_reader.program_setups(ROOT, FILES)
    assert len(set(SETUPS.values())) == len(SETUPS), "SETUPS names one setup per program: two name the same one"
    if len(found) > 1:
        assert _beyond(found, SETUPS) == [], "name in SETUPS the program each setup belongs to"
    for key in SETUPS:
        assert len([item for item in found if key in (*_keys(item), item.split(":")[0])]) <= 1, (key, found)


def test_no_log_file_grows_without_a_bound():
    assert _sinks(frozenset(APPENDS_ALLOWED)) == []


# >>> settings
def test_the_level_and_switch_settings_are_named_in_code():
    named = log_reader.level_settings(ROOT, FILES)
    missing = [s for s in (LEVEL_SETTING, SWITCH_SETTING, *CONSOLE_SETTINGS) if not log_reader.names_setting(named, s)]
    assert missing == [], named


def test_the_level_and_switch_settings_are_named_in_the_readme():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert [s for s in (LEVEL_SETTING, SWITCH_SETTING, *CONSOLE_SETTINGS) if s not in readme] == [], "the README must say how to flip the level"


# <<< settings


def test_every_allowance_is_still_true():
    modules = log_reader.modules_without_logger(ROOT, FILES, line_writers=LINE_WRITERS)
    handlers = log_reader.unlogged_handlers(ROOT, FILES, line_writers=LINE_WRITERS)
    assert _stale(NO_LOGGER_NEEDED, modules, whole_file=True) == []
    assert _stale(PRINTS_TO_STDOUT, log_reader.prints(ROOT, FILES), whole_file=True) == []
    assert _stale(PROPAGATE_OFF, log_reader.propagate_off(ROOT, FILES)) == []
    assert _stale(UNLOGGED_ENTRIES, *_unlogged_entries(), counted=True) == []
    assert _stale(SILENT_BY_DESIGN, handlers, counted=True) == []
    assert _stale(QUIET_OUTSIDE_CALLS, _outside_calls(), counted=True) == []
    assert _stale(SETUPS, log_reader.program_setups(ROOT, FILES), whole_file=True) == []
    allowed = frozenset(APPENDS_ALLOWED)
    assert [key for key in sorted(allowed) if _sinks(allowed - {key}) == _sinks(allowed)] == []
    reasons = [*NO_LOGGER_NEEDED.values(), *PRINTS_TO_STDOUT.values(), *PROPAGATE_OFF.values()]
    reasons += [*UNLOGGED_ENTRIES.values(), *SILENT_BY_DESIGN.values(), *QUIET_OUTSIDE_CALLS.values()]
    reasons += [*SETUPS.values(), *APPENDS_ALLOWED.values()]
    assert all(reasons), "each allowance names its reason"


# <<< static


# >>> content
# --- content: one real operation, no switch -------------------------------------------------------


@pytest.fixture
def logging_set_up(tmp_path, monkeypatch):
    """The project's own setup on a fresh root logger, so lines are read as its handlers render them."""
    monkeypatch.setenv(SWITCH_SETTING, str(tmp_path / "switch"))  # no test reads a live switch
    with log_checks.fresh_root():
        _set_up_logging()
        yield


def test_no_secret_or_message_text_reaches_a_line_at_debug(logging_set_up):
    log_checks.no_canary(_operation, PACKAGE)


def test_no_single_argument_reaches_a_line_at_debug(logging_set_up):
    run, names, others = _arguments()
    log_checks.no_argument_reaches_a_line(run, names, PACKAGE, others=others, refused=("class_name", "operation", "max_items", "device"))


def test_no_secret_reaches_stderr_when_a_line_cannot_be_written(logging_set_up):
    log_checks.no_canary_on_sink_failure(_operation, logger_name=PACKAGE)


@pytest.mark.parametrize(("method", "route", "status"), [("GET", "", 200), ("GET", "status.json", 200), ("GET", "none", 404), ("POST", "record", 200)])
def test_every_answer_of_the_viewer_writes_a_line(logging_set_up, monkeypatch, caplog, method, route, status):
    """At DEBUG an answered request is one line, served or refused, and no line holds the token its path carries."""
    mirror = SimpleNamespace(device="my-server-1", info=dict, record_stop=dict)
    monkeypatch.setattr(amt_mirror, "_by_token", lambda token: (mirror, True))
    httpd = amt_mirror._Server(("127.0.0.1", 0), amt_mirror._Handler)
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        with caplog.at_level(logging.DEBUG, logger=PACKAGE):
            connection = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
            connection.request(method, f"/m/zq-viewer-token/{route}")
            assert connection.getresponse().status == status
            connection.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
    lines = [r.getMessage() for r in caplog.records if r.name.startswith(PACKAGE)]
    assert len([line for line in lines if str(status) in line]) == 1, lines
    assert "zq-viewer-token" not in caplog.text


def test_a_request_the_viewer_cannot_parse_writes_a_line(logging_set_up, caplog):
    """It is refused before it has a path, so the line must not need one."""
    httpd = amt_mirror._Server(("127.0.0.1", 0), amt_mirror._Handler)
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        with caplog.at_level(logging.DEBUG, logger=PACKAGE), socket.create_connection(httpd.server_address, timeout=10) as raw:
            raw.sendall(b"zq-garbage\r\n\r\n")
            while raw.recv(4096):
                pass
    finally:
        httpd.shutdown()
        httpd.server_close()
    lines = [r.getMessage() for r in caplog.records if r.name.startswith(PACKAGE)]
    assert len(lines) == 1 and "400" in lines[0], lines
    assert "zq-garbage" not in caplog.text


def test_an_input_cannot_forge_a_log_line(logging_set_up):
    log_checks.one_record_per_input(lambda text: _operation((text,) * 4), PACKAGE)


def test_a_full_disk_does_not_fail_the_operation(logging_set_up):
    log_checks.survives_broken_sink(_quiet_operation, PACKAGE)


def _quiet_operation():
    _operation(("a", "b", "c", "d"))


# >>> content: stdio
# A stdio server only.
def test_stdout_holds_only_protocol_messages_at_debug(tmp_path):
    argv, stdin, env = _stdio(tmp_path / "switch")
    log_checks.stdout_is_protocol_only(argv, stdin, env, canaries=log_checks.CANARIES)


# <<< content: stdio


# The server runs on the 2.x SDK. `test_stdout_holds_only_protocol_messages_at_debug` still reads its stderr.
# <<< content


# >>> switch
# --- switch: the level flip on the real switch ----------------------------------------------------


@pytest.fixture
def switch(tmp_path, monkeypatch):
    """The project's own switch, pointed at a file in tmp_path. Returns (re-read call, file, advance, clock)."""
    path = tmp_path / "switch"
    monkeypatch.setenv(SWITCH_SETTING, str(path))
    with log_checks.fresh_root():
        check, advance, clock = _fit_switch(path)
        yield check, path, advance, clock


# >>> switch: running process
# The level flip, form one. A program that lives under a second leaves this out.
def test_debug_flips_on_and_off_with_no_restart(switch):
    check, path, _advance, _clock = switch
    log_checks.flips_without_restart(check, path, PACKAGE, poke=_flip_operation)


def _flip_operation():
    _operation(("a", "b", "c", "d"))


def test_a_running_process_flips_from_outside(tmp_path):
    path = tmp_path / "switch"
    start, poke = _child(path)
    log_checks.flips_in_a_child(start, poke, path)


# <<< switch: running process


# No program of this repository that logs lives for one event.


def test_no_switch_value_silences_a_warning_or_an_error(switch):
    check, path, _advance, _clock = switch
    log_checks.never_silences_errors(check, path, PACKAGE)


def test_a_bare_switch_line_stays_in_the_package(switch):
    check, path, _advance, _clock = switch
    log_checks.bare_debug_stays_in_the_package(check, path, PACKAGE)


def test_a_switch_line_cannot_move_a_library_the_product_did_not_list(switch):
    check, path, _advance, _clock = switch
    log_checks.refuses_an_unlisted_logger(check, path, PACKAGE, LISTED_LIBRARIES)


def test_a_raised_level_reverts_by_itself(switch):
    check, path, advance, clock = switch
    log_checks.reverts_by_itself(check, path, advance, PACKAGE, clock=clock)


# <<< switch


# >>> bounded
# --- bounded: no log grows for ever ---------------------------------------------------------------
# One inner block for each way a log is bounded. Delete the ones this product does not have, their
# constants and fit functions included. A library, or a stdio server whose client holds its stderr,
# has none: it deletes the whole block and its README says so.

# No program here opens a log file, so none sets a bound: each writes stderr, and the compose file holds it.


# >>> bounded: supervisor
# The program writes stderr, and the repo ships the unit that holds it: a compose file's logging
# block, or a journald drop-in. Delete when the repo ships no such unit.
UNIT_FILE = "deploy/compose.yaml"  # its path from the root
UNIT_KIND = "compose"  # "compose" or "journald"


def test_the_supervisor_bounds_the_log():
    found = log_bounds.config_bounds((ROOT / UNIT_FILE).read_text(encoding="utf-8"), UNIT_KIND)
    assert [(one.paths, one.missing) for one in found if one.missing] == []


# <<< bounded: supervisor


# <<< bounded


# --- fitted to amt-mcp ---------------------------------------------------------------------------


ANSWER = "<Envelope><Body><x>%s</x></Body></Envelope>"


def _set_up_logging():
    amt_gate.start_logging()


async def _through_the_server(name: str, arguments: dict):
    async with Client(amt_server.mcp) as client:
        return await client.call_tool(name, arguments)


def _wsman_get(answer: str = "plain", password: str = "plain", **arguments):
    """One real `amt_wsman_get`, sent by a client through the whole server. Only the vault and the wire are faked.

    A refusal quotes the argument to the caller that sent it. That text is the answer, never a log line, so it is not raised here.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv(amt_gate.TRANSPORT_ENV, "stdio")
        patch.setattr(amt_vault, "get_secret", lambda key: password)
        patch.setattr(amt_wsman, "_exchange", lambda *a: (200, None, ANSWER % answer))
        result = asyncio.run(_through_the_server("amt_wsman_get", arguments))
    if result.is_error:
        raise RuntimeError("the server refused the call")
    return result


def _operation(inputs):
    secret, password, address, message = inputs
    _wsman_get(answer=message, password=password, class_name="CIM_Chassis", selectors={"InstanceID": secret, "Name": address})
    with suppress(Exception):       # refused, and the refusal quotes what was sent
        _wsman_get(class_name=message, device=address)


def _arguments():
    names = list(inspect.signature(amt_server.amt_tools.amt_wsman_get).parameters)

    def run(selectors, **more):
        return _wsman_get(selectors={"InstanceID": selectors}, **more)

    others = {"class_name": "CIM_Chassis", "operation": "get", "max_items": 200, "device": amt_registry.get_device("my-server-1").key}
    return run, names, others


def _environment(switch_file: Path) -> dict[str, str]:
    kept = {k: v for k, v in os.environ.items() if not k.startswith("AMT_")}
    return {**kept, SWITCH_SETTING: str(switch_file), "AMT_STATE_DIR": str(switch_file.parent), "AMT_SHOT_DIR": str(switch_file.parent)}


SERVER = [sys.executable, str(ROOT / "amt_server.py"), "--transport", "stdio"]
HANDSHAKE = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
]  # fmt: skip


def _call(number: int, name: str, arguments: dict) -> dict:
    return {"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


def _lines(*messages) -> str:
    return "".join(json.dumps(m) + "\n" for m in messages)


def _stdio(switch_file: Path):
    switch_file.write_text("DEBUG\n")
    a, b, c, d = log_checks.CANARIES
    calls = [_call(2, "amt_get_skill", {"name": a}), _call(3, "amt_wsman_get", {"class_name": b, "device": c}),
             _call(4, f"{d}\n{log_checks.FORGED}", {"text": d}), _call(5, "amt_get_skill", {"name": f"x\n{log_checks.FORGED}"})]  # fmt: skip
    return SERVER, _lines(*HANDSHAKE, *calls), _environment(switch_file)


def _fit_switch(switch_file: Path):
    moved = [0.0]
    switch = amt_gate.start_logging()
    switch.clock = lambda: time.time() + moved[0]

    def check():
        switch._next = 0            # a second has passed since the last look
        amt_gate.check_log_switch()

    def advance(seconds):
        moved[0] += seconds

    return check, advance, switch.clock


def _child(switch_file: Path):
    held = {"sent": 1}

    def start():
        held["child"] = subprocess.Popen(SERVER, env=_environment(switch_file), text=True, start_new_session=True,
                                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        held["child"].stdin.write(_lines(*HANDSHAKE))
        return held["child"]

    def poke():
        held["sent"] += 1
        held["child"].stdin.write(_lines(_call(held["sent"], "amt_get_skill", {})))
        held["child"].stdin.flush()

    return start, poke

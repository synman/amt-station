"""The error text a caller reads: the state table, every live tool, refusal words and the logs.

On SDK 2.x only ToolError text reaches the caller. The wrapper in ``amt_gate`` turns every other
exception into ToolError(str(exc)), so the text matches 1.x and a board controller can still tell
"refused, nothing sent" from "sent, outcome unknown".
"""
from __future__ import annotations

import asyncio
import functools
import inspect
import logging
import re

import pytest
from mcp import Client
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError

import amt_gate
import amt_server as srv
from amt_write import _power_spec, _validate_boot_options

PLANTED = "planted-7f3a exploded"
# Copied verbatim from the board controller.
BOARD = re.compile(r"\b(?:confirmation_required|power_state_not_available|unknown_device|unknown_power_action|unknown_boot_option|boot_option_needs_\w+|boot_target_not_allowed)\b|\bnothing ran\b")


def _returns():
    return "v"


def _tool_error():
    raise ToolError("boom")


def _mcp_error():
    raise MCPError(code=-32602, message="protocol")


def _value_error():
    raise ValueError(PLANTED)


def _key_error():
    raise KeyError("x")


def _cancelled():
    raise asyncio.CancelledError()


def _interrupt():
    raise KeyboardInterrupt()


def _exit():
    raise SystemExit(3)


# (body, expected): a value, or the exception class and its text (None = any text).
ROWS = [
    (_returns, "v"),
    (_tool_error, (ToolError, "boom")),
    (_mcp_error, (MCPError, None)),
    (_value_error, (ToolError, PLANTED)),
    (_key_error, (ToolError, "'x'")),
    (_cancelled, (asyncio.CancelledError, None)),
    (_interrupt, (KeyboardInterrupt, None)),
    (_exit, (SystemExit, "3")),
]


def _as_async(body):
    async def run():
        return body()

    return run


def _outcome(fn):
    try:
        result = fn()
        return asyncio.run(result) if inspect.isawaitable(result) else result
    except BaseException as exc:  # the state table covers BaseException rows too
        return exc


@pytest.mark.parametrize("is_async", [False, True], ids=["plain", "async"])
@pytest.mark.parametrize("body,expected", ROWS, ids=[body.__name__ for body, _ in ROWS])
def test_state_table(body, expected, is_async):
    fn = _as_async(body) if is_async else body
    wrapped = amt_gate.wrap_tool_errors(fn)
    assert inspect.iscoroutinefunction(wrapped) is is_async
    out = _outcome(wrapped)
    if not isinstance(expected, tuple):
        assert out == expected
        return
    kind, text = expected
    assert isinstance(out, kind)
    if text is not None:
        assert str(out) == text
    if body in (_value_error, _key_error):  # re-raised from None: no chained original
        assert out.__cause__ is None and out.__suppress_context__


@pytest.fixture
def stdio(monkeypatch):
    monkeypatch.setenv(amt_gate.TRANSPORT_ENV, "stdio")


def _call(server, name, args=None):
    async def go():
        async with Client(server) as client:
            return await client.call_tool(name, args or {})

    return asyncio.run(go())


def _text(result):
    return " ".join(block.text for block in result.content if hasattr(block, "text"))


def _server_with(name, body):
    server = srv.build_server()
    server.add_tool(body, name=name)
    return server


@pytest.mark.parametrize("is_async", [False, True], ids=["plain", "async"])
def test_caller_reads_a_plain_exception_text(stdio, is_async):
    body = _as_async(_value_error) if is_async else _value_error
    result = _call(_server_with("probe", body), "probe")
    assert result.is_error is True
    assert _text(result) == f"Error executing tool probe: {PLANTED}"


def _planted(fn):
    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def planted(*args, **kwargs):
            raise ValueError(PLANTED)
    else:
        @functools.wraps(fn)
        def planted(*args, **kwargs):
            raise ValueError(PLANTED)
    return planted


_SAMPLE = {"string": "x", "integer": 1, "number": 1, "boolean": False, "array": [], "object": {}}


def _sample(prop, root):
    if "$ref" in prop:
        prop = root["$defs"][prop["$ref"].rsplit("/", 1)[1]]
    if "enum" in prop:
        return prop["enum"][0]
    if "anyOf" in prop:
        return _sample(next(b for b in prop["anyOf"] if b.get("type") != "null"), root)
    return _SAMPLE[prop["type"]]


def _fill(schema):
    props = schema.get("properties", {})
    return {name: _sample(props[name], schema) for name in schema.get("required", [])}


def test_every_live_tool_reports_a_planted_value_error_text(stdio):
    live = srv.mcp._tool_manager.list_tools()  # the internal Tool objects carry the function
    assert len(live) == 23
    server = srv.build_server()
    for tool in live:
        server.add_tool(_planted(tool.fn), name=tool.name, annotations=tool.annotations)

    async def go():
        async with Client(server) as client:
            return {tool.name: await client.call_tool(tool.name, _fill(tool.parameters))
                    for tool in live}

    for name, result in asyncio.run(go()).items():
        assert result.is_error is True and PLANTED in _text(result), name


def test_confirmation_refusal_reaches_the_caller(stdio):
    result = _call(srv.mcp, "amt_power", {"action": "restart", "confirmed": False})
    assert result.is_error is True
    assert "confirmation_required" in _text(result) and "Nothing was done" in _text(result)


def test_unknown_device_reaches_the_caller(stdio):
    result = _call(srv.mcp, "amt_status", {"device": "no-such-host"})
    assert result.is_error is True and "unknown_device" in _text(result)


def test_gate_refusal_reaches_the_caller_with_nothing_ran(monkeypatch):
    monkeypatch.setenv(amt_gate.TRANSPORT_ENV, "http")
    result = _call(srv.mcp, "amt_status", {})
    assert result.is_error is True and "nothing ran" in _text(result)


# unknown_power_action, unknown_boot_option and boot_option_needs_bool are direct validator calls:
# the tools' input schema (a Literal, the option names) stops them before the code, so no server
# call reaches them. The other refusal words are read through the server in test_write_tools.py.
def test_real_validators_raise_board_words_that_the_pattern_matches():
    texts = [
        str(_outcome(lambda: _power_spec("bogus"))),
        str(_outcome(lambda: _validate_boot_options({"no_such_option": True}))),
        str(_outcome(lambda: _validate_boot_options({"use_sol": 1}))),
    ]
    assert texts[0].startswith("unknown_power_action") and BOARD.search(texts[0])
    assert texts[1].startswith("unknown_boot_option") and BOARD.search(texts[1])
    assert texts[2].startswith("boot_option_needs_bool") and BOARD.search(texts[2])


def test_no_log_record_holds_a_planted_exception_text(stdio, caplog):
    amt_gate.configure_call_log()
    caplog.set_level(logging.DEBUG)
    _call(_server_with("probe", _value_error), "probe")
    assert PLANTED not in caplog.text

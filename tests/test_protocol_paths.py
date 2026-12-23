"""The gated server over real HTTP on both protocol paths.

uvicorn serves ``build_http_app`` on 127.0.0.1 at an OS-picked port in a thread; ``mcp.client``
speaks streamable HTTP to it. ``mode="auto"`` must negotiate 2026-07-28 and ``mode="legacy"`` a
2025 version. Nothing reaches an AMT device, the vault or the network: refusals come before any
transport, and the probe tool only counts its calls.
"""
import asyncio
import hashlib
import json
import logging
import threading
import time
from contextlib import contextmanager

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError

import amt_gate
import amt_server as srv

TOKEN = "made-up-test-token-not-a-secret"
WRONG = "made-up-wrong-token"
REFUSAL = amt_gate._REFUSAL
# Digest of the tool list a client receives, built by the recipe in test_tool_list_hash_is_pinned.
PINNED_TOOL_LIST_HASH = "fd176bc78177"
SKILL_TOOL = "amt_get_skill"
TIMEOUT = 10
HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
INIT_2025 = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "host-test", "version": "0"}}}
METHOD_NOT_FOUND = -32601
PROBE = {"title": "Probe", "readOnlyHint": True, "destructiveHint": False,
         "idempotentHint": True, "openWorldHint": False}


@pytest.fixture(autouse=True)
def _armed(monkeypatch):
    monkeypatch.setenv(amt_gate.HASH_ENV, hashlib.sha256(TOKEN.encode()).hexdigest())
    monkeypatch.setenv(amt_gate.TRANSPORT_ENV, "http")


@contextmanager
def _serving(app):
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        assert thread.is_alive() and time.monotonic() < deadline, "uvicorn did not start"
        time.sleep(0.02)
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        server.should_exit = True
        thread.join(15)
        assert not thread.is_alive(), "uvicorn did not shut down"


def _run(url, mode, token, body):
    async def go():
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        async with httpx2.AsyncClient(headers=headers, timeout=TIMEOUT) as http:
            async with Client(streamable_http_client(url, http_client=http), mode=mode) as client:
                return await body(client)

    return asyncio.run(go())


def _text(result):
    return " ".join(block.text for block in result.content if hasattr(block, "text"))


def _reply(response):
    """The JSON-RPC message of a response, from a plain JSON body or an SSE ``data:`` line."""
    data = next((line[6:] for line in response.text.splitlines() if line.startswith("data: ")),
                response.text)
    return json.loads(data)


def _probe_server(ran):
    server = srv.build_server()

    @server.tool(name="probe_count", annotations=PROBE)
    def probe_count() -> str:
        ran.append(1)
        return "ran"

    @server.tool(name="probe_request", annotations=PROBE)
    def probe_request(ctx: Context) -> str:
        return f"request {ctx.request_id}"

    @server.tool(name="probe_fail", annotations=PROBE)
    def probe_fail() -> str:
        raise ToolError("probe-marker-7731 failed")

    return server


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_tool_list_needs_no_bearer_and_lists_24(mode):
    with _serving(srv.build_http_app(srv.mcp)) as url:
        names = _run(url, mode, None, lambda c: c.list_tools())
    assert len(names.tools) == 24


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_negotiated_protocol_version(mode):
    async def body(client):
        return client.protocol_version

    with _serving(srv.build_http_app(srv.mcp)) as url:
        version = _run(url, mode, TOKEN, body)
    if mode == "auto":
        assert version == "2026-07-28"
    else:
        assert version.startswith("2025-"), version


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_tokenless_call_is_refused_and_the_body_does_not_run(mode):
    ran = []
    with _serving(srv.build_http_app(_probe_server(ran))) as url:
        result = _run(url, mode, None, lambda c: c.call_tool("probe_count", {}))
    assert result.is_error is True and REFUSAL in _text(result)
    assert ran == []


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_right_bearer_runs_the_tool_and_wrong_bearer_is_refused(mode):
    ran = []
    with _serving(srv.build_http_app(_probe_server(ran))) as url:
        right = _run(url, mode, TOKEN, lambda c: c.call_tool("probe_count", {}))
        wrong = _run(url, mode, WRONG, lambda c: c.call_tool("probe_count", {}))
    assert right.is_error is not True and _text(right) == "ran"
    assert wrong.is_error is True and REFUSAL in _text(wrong)
    assert ran == [1]


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_tokenless_prompt_get_is_refused_with_the_refusal_text(mode):
    async def body(client):
        with pytest.raises(MCPError) as caught:
            await client.get_prompt("anything")
        return caught.value

    with _serving(srv.build_http_app(srv.mcp)) as url:
        error = _run(url, mode, None, body)
    assert REFUSAL in error.error.message


def test_gated_power_refusal_reaches_the_bearer_client_as_text():
    with _serving(srv.build_http_app(srv.mcp)) as url:
        result = _run(url, "auto", TOKEN,
                      lambda c: c.call_tool("amt_power", {"action": "restart", "confirmed": False}))
    assert result.is_error is True and "confirmation_required" in _text(result)


def test_raw_console_post_gets_a_200_with_camel_case_is_error():
    body = {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "amt_power", "arguments": {"action": "restart", "confirmed": False}}}
    with _serving(srv.build_http_app(srv.mcp)) as url, httpx2.Client(timeout=TIMEOUT) as http:
        response = http.post(url, headers={**HEADERS, "Authorization": f"Bearer {TOKEN}"}, json=body)
    assert response.status_code == 200
    assert _reply(response)["result"]["isError"] is True


def test_request_context_reaches_a_tool_over_http():
    ran = []
    with _serving(srv.build_http_app(_probe_server(ran))) as url:
        result = _run(url, "auto", TOKEN, lambda c: c.call_tool("probe_request", {}))
    assert result.is_error is not True, _text(result)
    assert _text(result).startswith("request ")


def test_sdk_log_never_quotes_a_tool_error(caplog):
    sdk = logging.getLogger("mcp.server.mcpserver.server")
    original = sdk.level
    sdk.setLevel(logging.INFO)  # the SDK's own INFO line is what must stay silent
    try:
        amt_gate.configure_call_log()
        caplog.set_level(logging.DEBUG)
        with _serving(srv.build_http_app(_probe_server([]))) as url:
            result = _run(url, "auto", TOKEN, lambda c: c.call_tool("probe_fail", {}))
    finally:
        sdk.setLevel(original)
    assert result.is_error is True and "probe-marker-7731" in _text(result)
    assert "probe-marker-7731" not in caplog.text


def test_legacy_initialize_hands_out_no_session_and_allowed_hosts_are_ours():
    app = srv.build_http_app(srv.mcp, "amt.test")
    with _serving(app) as url, httpx2.Client(timeout=TIMEOUT) as http:
        allowed = http.post(url, headers={**HEADERS, "Host": "amt.test"}, json=INIT_2025)
        foreign = http.post(url, headers={**HEADERS, "Host": "evil.example"}, json=INIT_2025)
    assert allowed.status_code == 200
    assert "mcp-session-id" not in allowed.headers
    assert foreign.status_code == 421


def test_subscriptions_listen_is_unknown_without_a_bearer():
    """2.x would open a long-lived anonymous stream here; subscriptions=False makes it -32601."""
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "sub-test", "version": "0"},
            "io.modelcontextprotocol/clientCapabilities": {}}
    request = {"jsonrpc": "2.0", "id": 9, "method": "subscriptions/listen",
               "params": {"_meta": meta, "notifications": {"toolsListChanged": True}}}
    headers = {**HEADERS, "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "subscriptions/listen"}
    with _serving(srv.build_http_app(srv.mcp)) as url, httpx2.Client(timeout=TIMEOUT) as http:
        response = http.post(url, headers=headers, json=request)
    assert _reply(response)["error"]["code"] == METHOD_NOT_FOUND


def test_tool_list_hash_is_pinned(tmp_path, monkeypatch):
    for name in ("AMT_BEARER_SHA256", "AMT_CONSOLE_BEARER_SHA256", "AMT_BIND_HOST", "AMT_PORT",
                 "AMT_ALLOWED_HOSTS", "AMT_SECRETS_CLI", "AMT_PUBLIC_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))

    def drop_generated_titles(node):
        if isinstance(node, dict):
            return {k: drop_generated_titles(v) for k, v in node.items()
                    if not (k == "title" and isinstance(v, str))}
        return [drop_generated_titles(v) for v in node] if isinstance(node, list) else node

    # The pin covers the 23 tools that existed before the skill tool; amt_get_skill is left out by name.
    tools = sorted((t for t in asyncio.run(srv.mcp.list_tools()) if t.name != SKILL_TOOL), key=lambda tool: tool.name)
    rows = [{
        "name": tool.name,
        "description": tool.description,
        "input_schema": drop_generated_titles(tool.input_schema),
        "title": tool.annotations.title,
        "read_only": tool.annotations.read_only_hint,
        "destructive": tool.annotations.destructive_hint,
        "idempotent": tool.annotations.idempotent_hint,
        "open_world": tool.annotations.open_world_hint,
    } for tool in tools]
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert digest[:12] == PINNED_TOOL_LIST_HASH

"""Shared admin-token bearer gate for amt-mcp (Wiring B: pure ASGI + contextvar).

Convention: ``mcp-builder/reference/mcp_admin_token_gate.md``.

Invariants implemented here:

1. The HTTP layer rejects nothing. ``BearerContextMiddleware`` only records whether the
   presented bearer verified; every request reaches the MCP session manager unchanged.
2. The gate lives in the tool-dispatch wrapper (``GatedMCPServer.call_tool``), evaluated per
   call. amt-mcp is a FULLY GATED mount: every tool call, reads included, needs the bearer,
   because a read returns the managed host's live screen.
3. Refusal is an MCP tool-error result (``ToolError`` -> ``isError: true``), never an HTTP
   status code.
4. The transport is checked explicitly. Only an explicit ``AMT_TRANSPORT=stdio`` skips the
   check; any other value, or none, is treated as HTTP and gated (fail closed).
5. An unresolvable hash (``AMT_BEARER_SHA256`` unset or malformed) refuses every token.
6. A second principal, the management console, may hold its own bearer, configured the same way
   (``AMT_CONSOLE_BEARER_SHA256``, a SHA-256 hex digest). Either valid bearer runs a call; each call
   is logged with its principal name (``shared`` or ``console``), never the token or a hash. An
   unset or malformed console hash leaves only the shared bearer working.

The raw token is never stored, logged or accepted in configuration: only its SHA-256 hash
is configured, and a presented bearer is hashed and compared with ``hmac.compare_digest``.
"""
from __future__ import annotations

import asyncio
import contextvars
import functools
import hashlib
import hmac
import inspect
import logging
import os
import re
import time
from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ResourceError, ToolError
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_REQUEST

from amt_log_switch import Switch

HASH_ENV = "AMT_BEARER_SHA256"
CONSOLE_HASH_ENV = "AMT_CONSOLE_BEARER_SHA256"
SHARED, CONSOLE = "shared", "console"
TRANSPORT_ENV = "AMT_TRANSPORT"
TOKEN_NAME = "admin"

_HEX64 = re.compile(r"[0-9a-f]{64}")

# Every logger of this server sits under this name, so one switch line moves them all and no library.
PACKAGE = "amt_mcp"
# One record per tool call: tool name, principal name, outcome and time. Never an argument, a result or an error's text.
call_log = logging.getLogger("amt_mcp.calls")
log = logging.getLogger("amt_mcp.gate")
# The tool name is client-supplied and is logged before MCPServer validates it, so only a
# plain identifier is written; anything else (newline, space, control byte) is replaced,
# so a caller cannot forge a second record or an extra principal field.
_LOGGABLE_NAME = re.compile(r"[A-Za-z0-9_.\-]{1,64}")

# True only for the request currently being served, and only when its bearer verified.
# Default False: a process that never installs the middleware (stdio) fails closed.
_bearer_verified: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "amt_bearer_verified", default=False
)
# Which principal the verified bearer belongs to ("shared" or "console"); None when unverified.
_principal: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "amt_principal", default=None
)


# The (log-safe) name of the tool call being served, None outside a gated dispatch. A worker
# thread started with asyncio.to_thread inherits it, so code that shares a viewer's session can
# say which tool holds it (``amt_tools.InFlight``) without the call's arguments ever being kept.
_current_tool: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "amt_current_tool", default=None
)


def current_tool() -> str | None:
    """The name of the gated tool call this code runs under, or None."""
    return _current_tool.get()


def _hash_from_env(name: str) -> str | None:
    value = os.environ.get(name, "").strip().lower()
    return value if _HEX64.fullmatch(value) else None


def configured_hash() -> str | None:
    """Return the configured fleet SHA-256 hex digest, or None when unset or malformed."""
    return _hash_from_env(HASH_ENV)


def configured_console_hash() -> str | None:
    """Return the configured console SHA-256 hex digest, or None when unset or malformed."""
    return _hash_from_env(CONSOLE_HASH_ENV)


def identify_bearer(presented: str | None) -> str | None:
    """Return the principal name ("shared" or "console") whose configured hash the presented
    bearer hashes to, else None. An unresolvable shared hash refuses every token, the console's
    included. Each configured hash is compared in full with ``hmac.compare_digest`` and neither
    comparison is skipped once the other matches. If both hashes are equal the token is the
    fleet's, so the principal is "shared"."""
    fleet = configured_hash()
    if fleet is None or not presented:
        return None
    digest = hashlib.sha256(presented.encode("utf-8")).hexdigest()
    is_shared = hmac.compare_digest(digest, fleet)
    console = configured_console_hash()
    is_console = console is not None and hmac.compare_digest(digest, console)
    return SHARED if is_shared else CONSOLE if is_console else None


def verify_bearer(presented: str | None) -> bool:
    """True only when the presented bearer belongs to a configured principal."""
    return identify_bearer(presented) is not None


_switch: Switch | None = None


def start_logging() -> Switch:
    """The process's one logging setup: every line to stderr (stdout is the stdio MCP channel), the
    start level from ``AMT_LOG_LEVEL``, the switch file from ``AMT_LOG_SWITCH``."""
    global _switch
    # MCPServer's constructor set up logging already, with no time or level in a line, and the first
    # setup wins. Its handler goes, so that this one is the only one.
    root = logging.getLogger()
    for handler in [h for h in root.handlers if type(h) is logging.StreamHandler or type(h).__module__.startswith("rich")]:
        root.removeHandler(handler)
    _switch = Switch("AMT", package=PACKAGE).start()
    # The SDK's own INFO line quotes a tool's error text, which can echo a refused argument.
    logging.getLogger("mcp.server.mcpserver.server").setLevel(logging.WARNING)
    return _switch


def check_log_switch() -> None:
    """Follow the switch file, on each request and each turn of a viewer's loop. At most one stat a second."""
    if _switch is not None:
        _switch.check()


# The first path segment of the routes this app serves; every later segment can be a one-time token.
_ROUTES = frozenset({"mcp", "handoffs", "uploads", "intake"})


def _log_request(scope: dict, status: int, started: float) -> None:
    """One line per HTTP request, by route name only: a path here can carry a one-time url's token.
    An MCP request is DEBUG, because the call it carries has its own line."""
    segment = scope.get("path", "").split("/")[1:2]
    route = segment[0] if segment and segment[0] in _ROUTES else "other"
    level = logging.WARNING if status >= 500 or not status else logging.DEBUG if route == "mcp" else logging.INFO
    method = scope.get("method", "")
    log.log(level, "http method=%s route=%s status=%d ms=%d",
            method if _LOGGABLE_NAME.fullmatch(method) else "<invalid>", route, status, (time.monotonic() - started) * 1000)


def _error_type(exc: BaseException) -> str:
    """The type of the error a tool raised, seen through the ToolError it reaches the SDK as."""
    while isinstance(exc, ToolError) and (exc.__cause__ or exc.__context__) is not None:
        exc = exc.__cause__ or exc.__context__
    return type(exc).__name__


def is_stdio_transport() -> bool:
    """Explicit stdio only. Unset or unknown is HTTP, so the gate applies."""
    return os.environ.get(TRANSPORT_ENV, "").strip().lower() == "stdio"


def _bearer_from_scope(scope: dict) -> str | None:
    for key, value in scope.get("headers", []):
        if key.lower() == b"authorization":
            scheme, _, token = value.decode("latin-1").partition(" ")
            if scheme.lower() == "bearer" and token.strip():
                return token.strip()
            return None
    return None


class BearerContextMiddleware:
    """Pure ASGI middleware: records the bearer check result, rejects nothing."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        check_log_switch()
        started, status = time.monotonic(), 0

        async def watched(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        principal = identify_bearer(_bearer_from_scope(scope))
        reset = _bearer_verified.set(principal is not None)
        reset_principal = _principal.set(principal)
        try:
            await self.app(scope, receive, watched)
        finally:
            _log_request(scope, status, started)
            _principal.reset(reset_principal)
            _bearer_verified.reset(reset)


_REFUSAL = (
    f"this call requires the {TOKEN_NAME} bearer token header "
    "(Authorization: Bearer <token>); the call was refused and nothing ran"
)


def wrap_tool_errors(fn: Any) -> Any:
    """The tool as the SDK should see it: a failure the caller must read becomes ToolError(str(exc)).

    The SDK prefixes a ToolError's text with ``Error executing tool <name>: `` and reduces any other
    exception to the prefix alone, so the reason is lost. ToolError and MCPError pass unchanged.
    BaseException (cancellation, KeyboardInterrupt, SystemExit) is never caught.
    """
    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def async_tool(*args: Any, **kwargs: Any) -> Any:
            try:
                return await fn(*args, **kwargs)
            except (ToolError, MCPError):
                raise
            except Exception as exc:
                raise ToolError(str(exc)) from None

        return async_tool

    @functools.wraps(fn)
    def sync_tool(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except (ToolError, MCPError):
            raise
        except Exception as exc:
            raise ToolError(str(exc)) from None

    return sync_tool


class GatedMCPServer(MCPServer):
    """MCPServer whose every dispatch — tools, resources AND prompts — passes the
    admin-token gate over HTTP. The gate must cover more than ``tools/call``: a
    resource or prompt would otherwise be anonymous, and a screen-capture
    resource would hand out the managed host's live screen with no bearer.
    Custom HTTP routes sit outside dispatch and MUST check ``_bearer_verified``
    themselves, or carry their own key: the download handoff route
    (``amt_handoff``) is keyed by a one-time token minted only into a gated
    tool result."""

    def _require_bearer(self) -> None:
        # Fail closed: stdio is the only ungated transport, and only when set
        # explicitly; the contextvar defaults False so a missing middleware refuses.
        if not is_stdio_transport() and not _bearer_verified.get():
            raise ToolError(_REFUSAL)

    def add_tool(self, fn: Any, *args: Any, **kwargs: Any) -> None:
        # tool() registers through add_tool, so this one place covers every registration path.
        super().add_tool(wrap_tool_errors(fn), *args, **kwargs)

    async def call_tool(self, name: str, arguments: dict[str, Any], context: Any = None):
        # The one wrapper that logs every tool call, so a new tool is covered the day it is added.
        check_log_switch()
        logged = name if _LOGGABLE_NAME.fullmatch(name) else "<invalid-name>"
        try:
            self._require_bearer()
        except ToolError:
            call_log.warning("tool=%s principal=none outcome=refused", logged)
            raise
        principal = _principal.get() or "stdio"
        call_log.debug("tool=%s principal=%s outcome=started", logged, principal)
        started = time.monotonic()
        reset = _current_tool.set(logged)
        try:
            result = await super().call_tool(name, arguments, context=context)
        except BaseException as exc:
            # The type only: the text can quote an argument the call was refused for.
            call_log.warning("tool=%s principal=%s outcome=%s ms=%d error=%s", logged, principal,
                             "cancelled" if isinstance(exc, asyncio.CancelledError) else "failed",
                             (time.monotonic() - started) * 1000, _error_type(exc))
            raise
        finally:
            _current_tool.reset(reset)
        call_log.info("tool=%s principal=%s outcome=ok ms=%d", logged, principal, (time.monotonic() - started) * 1000)
        return result

    async def read_resource(self, *args: Any, **kwargs: Any):
        check_log_switch()
        if not is_stdio_transport() and not _bearer_verified.get():
            log.warning("resource read refused")
            raise ResourceError(_REFUSAL)
        log.info("resource read principal=%s", _principal.get() or "stdio")
        return await super().read_resource(*args, **kwargs)

    async def get_prompt(self, *args: Any, **kwargs: Any):
        # A protocol error carries the refusal text to the client, not "Internal server error".
        if not is_stdio_transport() and not _bearer_verified.get():
            raise MCPError(code=INVALID_REQUEST, message=_REFUSAL)
        return await super().get_prompt(*args, **kwargs)

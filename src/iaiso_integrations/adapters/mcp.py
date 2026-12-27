"""MCP adapter — the framework-agnostic wedge.

MCP (Model Context Protocol) is the common tool-call transport, so gating it once governs every agent
that speaks MCP, whatever framework built it. This adapter has NO hard dependency on an MCP SDK: you
call `check()` in your server's tool-dispatch, or wrap a handler with `@governed(session)`.

Covers OWASP ASI: Tool Misuse (every call is gated), Goal Hijack / Excessive Agency (pressure stops
runaway tool loops), with a tamper-evident record via the gate's audit sink.
"""
from __future__ import annotations

from ..gate import GateSession, Verdict


class IAIsoDenied(PermissionError):
    """Raised when the gate denies a tool call. Carries the Verdict."""
    def __init__(self, verdict: Verdict):
        super().__init__(f"IAIso denied {verdict.action!r}: {verdict.reason}")
        self.verdict = verdict


def check(session: GateSession, tool_name: str, arguments: dict | None = None, *,
          tokens: int = 0, depth: int = 0, required_scope: str | None = None) -> Verdict:
    """Gate a single MCP tool call. Returns a Verdict (truthy if allowed)."""
    return session.guard(f"mcp:{tool_name}", tokens=tokens, tool_calls=1, depth=depth,
                         context={"arguments": arguments or {}}, required_scope=required_scope)


def governed(session: GateSession, *, required_scope: str | None = None):
    """Decorator for an MCP tool handler `fn(name, arguments, ...)`; raises IAIsoDenied on deny."""
    def wrap(fn):
        def inner(name, arguments=None, *a, **kw):
            v = check(session, name, arguments, required_scope=required_scope)
            if not v.allow:
                raise IAIsoDenied(v)
            return fn(name, arguments, *a, **kw)
        inner.__name__ = getattr(fn, "__name__", "governed_tool")
        return inner
    return wrap


class GovernedDispatcher:
    """Wrap an MCP server's tool registry: dispatch() gates, then calls the real handler.
    `handlers` maps tool_name -> callable(arguments)->result."""
    def __init__(self, session: GateSession, handlers: dict, required_scope: str | None = None):
        self.session = session
        self.handlers = handlers
        self.required_scope = required_scope

    def dispatch(self, tool_name: str, arguments: dict | None = None):
        v = check(self.session, tool_name, arguments, required_scope=self.required_scope)
        if not v.allow:
            raise IAIsoDenied(v)
        if tool_name not in self.handlers:
            raise KeyError(tool_name)
        return self.handlers[tool_name](arguments or {})

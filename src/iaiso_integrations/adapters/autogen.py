"""AutoGen / AG2 adapter — gate a registered function/tool (no agent rewrite).

Wrap a Python function before registering it with an AutoGen agent so each invocation is gated.
No hard dependency on autogen/ag2.

Covers OWASP ASI: Tool Misuse, Excessive Agency.
"""
from __future__ import annotations

from ..gate import GateSession
from .mcp import IAIsoDenied


def govern_function(session: GateSession, fn, *, name: str | None = None,
                    required_scope: str | None = None):
    """Return a wrapped `fn` that gates on every call (preserves name/doc for AutoGen registration)."""
    tool_name = name or getattr(fn, "__name__", "tool")

    def wrapped(*a, **kw):
        v = session.guard(f"ag:{tool_name}", tool_calls=1, context={"args": a, "kwargs": kw},
                          required_scope=required_scope)
        if not v.allow:
            raise IAIsoDenied(v)
        return fn(*a, **kw)

    wrapped.__name__ = tool_name
    wrapped.__doc__ = getattr(fn, "__doc__", None)
    return wrapped

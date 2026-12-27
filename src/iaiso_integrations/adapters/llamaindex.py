"""LlamaIndex adapter — a governed tool wrapper (the TrustedAgentWorker pattern).

Wrap a LlamaIndex tool (FunctionTool / BaseTool: has `.metadata.name` and `.call`) so every call is
gated. No hard dependency on llama-index.

Covers OWASP ASI: Tool Misuse, Identity & Privilege Abuse (per-call scope).
"""
from __future__ import annotations

from ..gate import GateSession
from .mcp import IAIsoDenied


def _tool_name(tool) -> str:
    meta = getattr(tool, "metadata", None)
    if meta is not None and getattr(meta, "name", None):
        return meta.name
    return getattr(tool, "name", getattr(tool, "__name__", "tool"))


def govern_tool(session: GateSession, tool, *, required_scope: str | None = None):
    """Return a wrapper exposing `.call(*a, **kw)` that gates then delegates to the tool."""
    name = _tool_name(tool)

    class _Governed:
        metadata = getattr(tool, "metadata", None)

        def call(self, *a, **kw):
            v = session.guard(f"li:{name}", tool_calls=1, context={"args": a, "kwargs": kw},
                              required_scope=required_scope)
            if not v.allow:
                raise IAIsoDenied(v)
            call = getattr(tool, "call", None) or getattr(tool, "__call__", None) or tool
            return call(*a, **kw)

        __call__ = call

    return _Governed()

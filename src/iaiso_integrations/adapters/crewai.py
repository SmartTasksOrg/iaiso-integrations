"""CrewAI adapter — gate tool execution via CrewAI's own tool interface (no agent rewrite).

Wrap any CrewAI tool so its run goes through the IAIso gate; a denial raises before the tool fires.
No hard dependency on crewai — works by wrapping the tool's callable.

Covers OWASP ASI: Tool Misuse, Excessive Agency.
"""
from __future__ import annotations

from ..gate import GateSession
from .mcp import IAIsoDenied   # reuse the same denial type across adapters


def govern_tool(session: GateSession, tool, *, required_scope: str | None = None):
    """Wrap a CrewAI tool (anything with a `.name` and a `.run`/`._run`/`__call__`). Returns the same
    tool with its execution gated. Falls back to wrapping a plain callable."""
    name = getattr(tool, "name", getattr(tool, "__name__", "tool"))

    def gate(args_repr):
        v = session.guard(f"crew:{name}", tool_calls=1, context={"args": args_repr},
                          required_scope=required_scope)
        if not v.allow:
            raise IAIsoDenied(v)

    # Wrap a real tool method (CrewAI BaseTool uses _run / run). Never patch __call__ on a plain
    # function — Python dispatches calls via the type, so the instance attribute would be ignored
    # and the gate silently skipped.
    if not isinstance(tool, type):
        for attr in ("_run", "run"):
            orig = getattr(tool, attr, None)
            if callable(orig):
                def wrapped(*a, __orig=orig, **kw):
                    gate({"args": a, "kwargs": kw})
                    return __orig(*a, **kw)
                try:
                    setattr(tool, attr, wrapped)
                    return tool
                except Exception:
                    break
    # plain callable fallback (lambdas, functions, anything else callable)
    def inner(*a, **kw):
        gate({"args": a, "kwargs": kw})
        return tool(*a, **kw)
    inner.__name__ = getattr(tool, "__name__", "governed_tool")
    return inner

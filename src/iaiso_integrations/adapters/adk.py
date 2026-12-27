"""Google ADK adapter — plug into ADK's before_tool_callback plugin point (no agent rewrite).

ADK lets a plugin return a dict from `before_tool_callback` to short-circuit a tool call. This builds
that callback from an IAIso gate session: deny -> return a blocked result, allow -> return None (ADK
proceeds). No hard dependency on google-adk.

Covers OWASP ASI: Tool Misuse, Excessive Agency.
"""
from __future__ import annotations

from ..gate import GateSession


def before_tool_callback(session: GateSession, *, required_scope: str | None = None):
    """Return an ADK-style callback `(tool, args, tool_context) -> dict|None`."""
    def callback(tool=None, args=None, tool_context=None, **kw):
        name = getattr(tool, "name", kw.get("tool_name", "tool"))
        v = session.guard(f"adk:{name}", tool_calls=1, context={"args": args},
                          required_scope=required_scope)
        if not v.allow:
            # ADK treats a returned dict as the tool result, skipping execution
            return {"status": "denied", "error": f"IAIso: {v.reason}", "iaiso_reason": v.reason}
        return None
    return callback

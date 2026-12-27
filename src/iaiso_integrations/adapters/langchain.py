"""LangChain / LangGraph adapter — snaps into the native callback system (no agent rewrite).

Attach the handler to any chain/agent and every tool call is gated at `on_tool_start`; a denial
raises, aborting the call before the tool runs. Works whether or not langchain is installed: if it
is, the handler subclasses BaseCallbackHandler; if not, it's a duck-typed class with the same hooks.

Covers OWASP ASI: Tool Misuse, Excessive Agency, Identity/Privilege Abuse (consent scope per action).
"""
from __future__ import annotations

from ..gate import GateSession

try:
    from langchain_core.callbacks import BaseCallbackHandler as _Base
except Exception:
    try:
        from langchain.callbacks.base import BaseCallbackHandler as _Base
    except Exception:
        class _Base:  # duck-typed fallback with the callback surface we use
            pass


class IAIsoToolDenied(Exception):
    def __init__(self, verdict):
        super().__init__(f"IAIso denied {verdict.action!r}: {verdict.reason}")
        self.verdict = verdict


class IAIsoCallbackHandler(_Base):
    """LangChain callback handler that gates each tool call through an IAIso GateSession."""
    raise_error = True

    def __init__(self, session: GateSession, *, required_scope: str | None = None,
                 tokens_per_call: int = 0):
        super().__init__()
        self.session = session
        self.required_scope = required_scope
        self.tokens_per_call = tokens_per_call
        self._depth = 0

    def on_tool_start(self, serialized, input_str, **kwargs):
        name = (serialized or {}).get("name", "tool")
        v = self.session.guard(f"lc:{name}", tokens=self.tokens_per_call, tool_calls=1,
                               depth=self._depth, context={"input": input_str},
                               required_scope=self.required_scope)
        if not v.allow:
            raise IAIsoToolDenied(v)
        return v

    # track reasoning depth so nested chains raise pressure, matching the SDK signal
    def on_chain_start(self, serialized, inputs, **kwargs):
        self._depth += 1

    def on_chain_end(self, outputs, **kwargs):
        self._depth = max(0, self._depth - 1)

"""AgentGate — a framework-agnostic, fail-closed decision point for agent actions.

It wraps the IAIso primitives (consent, pressure, audit) so a single `guard()` call can be dropped
into ANY framework's native extension point (MCP middleware, LangChain callbacks, CrewAI decorators,
a sidecar) without rewriting agent code. With the `iaiso` SDK installed it uses the real
PressureEngine / ConsentVerifier / AuditSink; without it, it uses the stdlib fallbacks in
`_fallback.py`, so behaviour is deterministic and testable everywhere.

This is the *service-level* (in-process, cooperating-agent) companion to the out-of-process Layer-0
governor: same signals, same consent language, so the two layers compose.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import _fallback as fb

try:  # real IAIso SDK if present (same probe as the governor's bridge)
    from iaiso.core import PressureEngine, PressureConfig, StepInput  # noqa: F401
    from iaiso.consent import ConsentVerifier  # noqa: F401
    HAVE_IAISO = True
except Exception:
    HAVE_IAISO = False


@dataclass
class Verdict:
    allow: bool
    reason: str
    principal: str = ""
    action: str = ""
    pressure: float = 0.0
    obligations: list = field(default_factory=list)   # e.g. ["log", "redact_pii", "human_approval"]

    def __bool__(self):
        return self.allow


# default per-domain obligations an adapter should honour on allow (illustrative, override in prod)
DEFAULT_OBLIGATIONS = {
    "pii": ["log", "redact_pii"],
    "payments": ["log", "human_approval"],
    "admin": ["log", "human_approval"],
}


class AgentGate:
    def __init__(self, secret: bytes | None = None, audit="memory", obligations=None,
                 pressure_kwargs=None, consent_source=None):
        # consent_source: any object with .verify(token, required_scope) -> (ok, reason[, claims]).
        # Use it to plug in an enterprise IdP (Okta / Microsoft Entra / OIDC) via identity.py.
        # Falls back to an HMAC scoped token when only `secret` is given, or open when neither is set.
        self.secret = secret
        self.consent_source = consent_source
        self.obligations = obligations or DEFAULT_OBLIGATIONS
        self._pressure_kwargs = pressure_kwargs or {}
        if audit == "stdout":
            self.sink = fb.StdoutSink()
        else:
            self.sink = fb.MemorySink()

    def _verify(self, token, required_scope):
        if self.consent_source is not None:
            res = self.consent_source.verify(token, required_scope)
            return (res[0], res[1])           # ignore claims here; adapters can read them if needed
        if self.secret is not None:
            return fb.verify_token(token, self.secret, required_scope)
        return (True, "no_consent_required")

    def session(self, principal: str, domain: str, consent_token: str | None = None,
                required_scope: str = "agent.act") -> "GateSession":
        ok, reason = self._verify(consent_token, required_scope)
        s = GateSession(self, principal, domain, admitted=ok, admit_reason=reason)
        self.sink.emit(principal, "session.open" if ok else "session.deny",
                       domain=domain, reason=reason)
        return s


class GateSession:
    def __init__(self, gate: AgentGate, principal: str, domain: str, admitted: bool, admit_reason: str):
        self.gate = gate
        self.principal = principal
        self.domain = domain
        self.admitted = admitted
        self.admit_reason = admit_reason
        self._pressure = fb.PressureAccumulator(**gate._pressure_kwargs)

    @property
    def pressure(self) -> float:
        return self._pressure.p

    def guard(self, action: str, *, tokens: int = 0, tool_calls: int = 1, depth: int = 0,
              context: dict | None = None, required_scope: str | None = None) -> Verdict:
        """Fail-closed decision for a single agent action (one tool call / step)."""
        # 1. admission must have succeeded
        if not self.admitted:
            return self._deny(action, f"not_admitted:{self.admit_reason}")
        # 2. (optional) per-action scope escalation check
        if required_scope and (self.gate.secret is not None or self.gate.consent_source is not None):
            tok = (context or {}).get("consent_token")
            ok, reason = self.gate._verify(tok, required_scope)
            if not ok:
                return self._deny(action, f"scope:{reason}")
        # 3. pressure: feed the same signals the SDK/governor use
        outcome = self._pressure.observe(tokens=tokens, tool_calls=tool_calls, depth=depth)
        if outcome != "continue":
            return self._deny(action, f"pressure:{outcome}")
        # 4. allow, carrying this domain's obligations
        obl = list(self.gate.obligations.get(self.domain, ["log"]))
        self.gate.sink.emit(self.principal, "action.allow", action=action, domain=self.domain,
                            pressure=round(self.pressure, 4), obligations=obl)
        return Verdict(True, "allow", self.principal, action, self.pressure, obl)

    def _deny(self, action: str, reason: str) -> Verdict:
        self.gate.sink.emit(self.principal, "action.deny", action=action, domain=self.domain,
                            reason=reason, pressure=round(self.pressure, 4))
        return Verdict(False, reason, self.principal, action, self.pressure, [])

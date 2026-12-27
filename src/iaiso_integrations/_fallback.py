"""Standalone fallbacks so the gate runs with or without the IAIso SDK installed.

Mirrors the IAIso primitives (scoped consent tokens, a pressure accumulator, an audit sink) using
only the stdlib, so adapters have deterministic, testable behaviour everywhere. When `iaiso` IS
installed, gate.py uses the real SDK instead and these are unused. The fallback consent token is a
compact HMAC-signed scope grant — the same shape of claim the SDK's ConsentScope carries.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field


# ----------------------------------------------------------------- consent (HMAC scoped token)
def issue_token(secret: bytes, subject: str, scopes, ttl_seconds: int = 3600, now=None) -> str:
    now = time.time() if now is None else now
    body = {"sub": subject, "scopes": list(scopes), "exp": now + ttl_seconds}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(secret, payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _scope_grants(held: str, required: str) -> bool:
    # "agent.*" grants "agent.act"; exact match grants itself
    if held == required:
        return True
    if held.endswith(".*") and required.startswith(held[:-1]):
        return True
    return held == "*"


def verify_token(token: str, secret: bytes, required_scope: str, now=None) -> tuple:
    """Fail-closed. Returns (ok, reason)."""
    now = time.time() if now is None else now
    if not token or "." not in token:
        return False, "no_token"
    payload, _, sig = token.rpartition(".")
    expect = hmac.new(secret, payload.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expect):
        return False, "bad_signature"
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        body = json.loads(raw)
    except Exception:
        return False, "malformed"
    if now >= body.get("exp", 0):
        return False, "expired"
    if required_scope and not any(_scope_grants(s, required_scope) for s in body.get("scopes", [])):
        return False, "scope_not_granted"
    return True, "ok"


# ----------------------------------------------------------------- pressure accumulator
@dataclass
class PressureAccumulator:
    """Deterministic stand-in for IAIso's PressureEngine, fed from the SAME signals (tokens, tool
    calls, reasoning depth). Thresholds mirror the governor's bridge demo config; calibrate for prod."""
    escalation_threshold: float = 0.6
    token_coefficient: float = 0.0002
    tool_coefficient: float = 0.002
    depth_coefficient: float = 0.05
    dissipation_per_step: float = 0.1
    p: float = 0.0

    def observe(self, tokens: int = 0, tool_calls: int = 0, depth: int = 0) -> str:
        self.p += (tokens * self.token_coefficient
                   + tool_calls * self.tool_coefficient
                   + depth * self.depth_coefficient)
        self.p = max(0.0, self.p - self.dissipation_per_step)
        return "escalate" if self.p >= self.escalation_threshold else "continue"


# ----------------------------------------------------------------- audit sink
@dataclass
class MemorySink:
    events: list = field(default_factory=list)

    def emit(self, execution_id: str, kind: str, **data):
        self.events.append({"execution_id": execution_id, "kind": kind, "ts": time.time(), "data": data})


class StdoutSink:
    def emit(self, execution_id: str, kind: str, **data):
        print(json.dumps({"execution_id": execution_id, "kind": kind, "data": data}, default=str))

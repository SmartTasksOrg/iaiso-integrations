"""Does this match what you're seeing?  —  iaiso-integrations symptom reproduction.

    python -m pytest tests/test_symptoms.py -q
    python tests/test_symptoms.py

Reproduces the framework-level symptoms teams report when wiring agents (MCP,
LangChain, CrewAI, ...), using the real AgentGate API with the stdlib fallback so
it runs with no external services.
"""
from iaiso_integrations import AgentGate, _fallback as fb

SECRET = b"demo-key-demo-key-demo-key-demo!"[:32]


def _session(scope_needed="agent.act", grant=("agent.act", "agent.pay")):
    gate = AgentGate(secret=SECRET)
    token = fb.issue_token(SECRET, "agent-7", list(grant), ttl_seconds=3600)
    return gate.session("agent-7", domain="payments",
                        consent_token=token, required_scope=scope_needed)


def check_symptom_no_gate_at_the_tool_call():
    """SYMPTOM: 'our guardrails stop at the model, not at the tool call.'
    guard() is a fail-closed decision at the tool boundary — a routine call is
    allowed, with obligations attached."""
    v = _session().guard("read_doc", tool_calls=1)
    assert v.allow is True
    return v


def check_symptom_runaway_agent_keeps_calling_tools():
    """SYMPTOM: 'an agent looped and kept hammering tools; nothing stopped it.'
    Accumulated pressure crosses the escalation threshold and the gate denies."""
    s = _session()
    last = None
    for _ in range(30):
        last = s.guard("charge_card", tokens=2000, tool_calls=8, depth=4)
    assert last.allow is False and "pressure" in last.reason
    return last, s.pressure


def check_symptom_over_scoped_token_is_accepted_everywhere():
    """SYMPTOM: 'agents act with over-scoped IdP tokens.'
    A token granted agent.act/agent.pay does NOT satisfy an agent.admin requirement
    — the session is never admitted."""
    s = _session(scope_needed="agent.admin")
    assert s.admitted is False
    return s.admit_reason


def check_symptom_no_gate_means_default_open():
    """SYMPTOM: 'without a consent token the call just goes through.'
    With a secret set, a session with no token is fail-closed, not open."""
    v = AgentGate(secret=SECRET).session("agent-7", "payments").guard("read_doc")
    assert v.allow is False
    return v.reason


if __name__ == "__main__":
    print("=" * 72)
    print("iaiso-integrations — do these symptoms match yours?")
    print("=" * 72)
    v = check_symptom_no_gate_at_the_tool_call()
    print("\n[1] 'Our guardrails stop at the model, not at the tool call.'")
    print(f"    WITH a gate at the tool: guard('read_doc') -> allow={v.allow} obligations={v.obligations}")
    last, pressure = check_symptom_runaway_agent_keeps_calling_tools()
    print("\n[2] 'An agent looped and kept hammering tools; nothing stopped it.'")
    print(f"    UNCONTROLLED: the loop runs until something external breaks")
    print(f"    WITH the gate: after sustained load -> allow={last.allow} reason={last.reason!r} pressure={pressure:.1f}  -> CONTAINED")
    reason = check_symptom_over_scoped_token_is_accepted_everywhere()
    print("\n[3] 'Agents act with over-scoped tokens.'")
    print(f"    token has agent.act/agent.pay, action needs agent.admin -> admitted=False ({reason})  -> DENIED")
    r = check_symptom_no_gate_means_default_open()
    print("\n[4] 'Without a consent token the call just goes through.'")
    print(f"    WITH the gate: no token -> allow=False ({r!r})  -> fail-closed")
    print("\nSwap the stdlib fallback for identity.entra()/okta() to verify real IdP tokens.")
    print("ALL CHECKS PASSED - demonstrated on these example inputs.")
    print("(The control fired on these cases; engineering validity, not a field-efficacy claim.)")

# --- pytest entry points (assertions live in the check_* functions above) ---
def test_symptom_no_gate_at_the_tool_call():
    check_symptom_no_gate_at_the_tool_call()
def test_symptom_runaway_agent_keeps_calling_tools():
    check_symptom_runaway_agent_keeps_calling_tools()
def test_symptom_over_scoped_token_is_accepted_everywhere():
    check_symptom_over_scoped_token_is_accepted_everywhere()
def test_symptom_no_gate_means_default_open():
    check_symptom_no_gate_means_default_open()

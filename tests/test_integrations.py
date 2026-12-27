"""Tests for iaiso-integrations (run against the stdlib fallback; identical behaviour with the SDK).
   PYTHONPATH=src python -m pytest tests/ -q"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from iaiso_integrations import AgentGate, Verdict
from iaiso_integrations._fallback import issue_token
from iaiso_integrations.adapters import mcp
from iaiso_integrations.adapters.langchain import IAIsoCallbackHandler, IAIsoToolDenied
from iaiso_integrations.governor_plugins import consent_attest_plugin as cap


SECRET = b"s3cr3t"


# ---- consent / admission (fail-closed) ----------------------------------------------
def test_no_secret_means_open_admission():
    g = AgentGate(secret=None)
    s = g.session("alice", "search")
    assert s.admitted and s.guard("x").allow


def test_valid_consent_admits():
    g = AgentGate(secret=SECRET)
    tok = issue_token(SECRET, "alice", ["agent.act"])
    s = g.session("alice", "pii", consent_token=tok)
    assert s.admitted


def test_missing_or_bad_consent_denies():
    g = AgentGate(secret=SECRET)
    assert not g.session("alice", "pii").admitted                      # no token
    assert not g.session("alice", "pii", consent_token="garbage.sig").admitted
    s = g.session("alice", "pii", consent_token="garbage.sig")
    assert s.guard("read").allow is False                              # action also denied


def test_expired_token_denies():
    tok = issue_token(SECRET, "alice", ["agent.act"], ttl_seconds=-1)
    assert not AgentGate(secret=SECRET).session("alice", "pii", consent_token=tok).admitted


def test_scope_prefix_grant():
    tok = issue_token(SECRET, "alice", ["agent.*"])
    s = AgentGate(secret=SECRET).session("alice", "pii", consent_token=tok, required_scope="agent.act")
    assert s.admitted


# ---- pressure stops runaway tool loops ----------------------------------------------
def test_pressure_escalates_and_denies():
    g = AgentGate(secret=None)
    s = g.session("bot", "search")
    denied = False
    for _ in range(50):
        if not s.guard("loop", tool_calls=20, depth=3).allow:
            denied = True
            break
    assert denied, "sustained heavy tool use must trip pressure"


def test_light_use_stays_allowed():
    s = AgentGate(secret=None).session("bot", "search")
    assert all(s.guard("ok", tool_calls=1).allow for _ in range(20))


# ---- obligations carried on allow ---------------------------------------------------
def test_domain_obligations():
    s = AgentGate(secret=None).session("alice", "payments")
    v = s.guard("charge")
    assert v.allow and "human_approval" in v.obligations


# ---- MCP adapter --------------------------------------------------------------------
def test_mcp_dispatch_allows_and_denies():
    g = AgentGate(secret=None)
    s = g.session("bot", "search")
    calls = []
    d = mcp.GovernedDispatcher(s, {"web_search": lambda args: calls.append(args) or "ok"})
    assert d.dispatch("web_search", {"q": "hi"}) == "ok"
    assert calls == [{"q": "hi"}]
    # trip pressure, then the next dispatch must raise
    for _ in range(50):
        try:
            d.dispatch("web_search", {"q": "x"} )
        except mcp.IAIsoDenied:
            return
        # inflate pressure directly via a heavy guard
        s.guard("heavy", tool_calls=50, depth=5)
    raise AssertionError("expected IAIsoDenied once pressure escalates")


def test_mcp_governed_decorator_blocks():
    s = AgentGate(secret=SECRET).session("bot", "pii")   # no token -> not admitted
    @mcp.governed(s)
    def handler(name, arguments=None):
        return "ran"
    try:
        handler("read_file", {"path": "/etc/passwd"})
        raise AssertionError("should have been denied")
    except mcp.IAIsoDenied as e:
        assert "not_admitted" in e.verdict.reason


# ---- LangChain callback -------------------------------------------------------------
def test_langchain_handler_blocks_on_deny():
    s = AgentGate(secret=SECRET).session("bot", "pii")   # not admitted (no token)
    h = IAIsoCallbackHandler(s)
    try:
        h.on_tool_start({"name": "shell"}, "rm -rf /")
        raise AssertionError("should raise")
    except IAIsoToolDenied as e:
        assert not e.verdict.allow


def test_langchain_handler_allows_when_admitted():
    tok = issue_token(SECRET, "bot", ["agent.act"])
    s = AgentGate(secret=SECRET).session("bot", "search", consent_token=tok)
    v = IAIsoCallbackHandler(s).on_tool_start({"name": "web"}, "query")
    assert v.allow


# ---- governor plugin (inward symbiosis) ---------------------------------------------
class _Reg:
    def __init__(self): self.admit = []
    def on_admit(self, fn): self.admit.append(fn)
    def add_pressure(self, fn): pass
    def on_lifecycle(self, fn): pass
    def on_event(self, fn): pass


def test_governor_plugin_vetoes_unattested():
    reg = _Reg()
    cap.make_plugin(attestor=lambda p: p == "trusted-agent")(reg)
    check = reg.admit[0]
    assert check("rogue", "pay", "env-1", {}) == "not_attested"
    assert check("trusted-agent", "pay", "env-1", {}) is None


def test_governor_plugin_vetoes_unconsented():
    reg = _Reg()
    cap.make_plugin(attestor=lambda p: True, consent_ok=lambda p, d: d != "admin")(reg)
    check = reg.admit[0]
    assert check("x", "admin", "e", {}) == "consent_denied"
    assert check("x", "search", "e", {}) is None


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-q"]))

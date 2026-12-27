"""Tests for the 0.2.0 batch: CrewAI/LlamaIndex/ADK/AutoGen adapters, the HTTP sidecar, and
   enterprise-IdP (Okta/Entra/OIDC) consent verification with a real RS256 token.
   PYTHONPATH=src python -m pytest tests/test_adapters_identity.py -q"""
import os
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from iaiso_integrations import AgentGate
from iaiso_integrations.adapters import crewai, llamaindex, adk, autogen, sidecar
from iaiso_integrations.adapters.mcp import IAIsoDenied


def admitted_session():
    return AgentGate(secret=None).session("bot", "search")


# ---- CrewAI ----
def test_crewai_wraps_callable_and_denies_on_pressure():
    s = admitted_session()
    ran = []
    gov = crewai.govern_tool(s, lambda x: ran.append(x) or "ok")
    assert gov("hi") == "ok" and ran == ["hi"]
    for _ in range(60):
        try:
            gov("x")
        except IAIsoDenied:
            return
        s.guard("heavy", tool_calls=40, depth=5)
    raise AssertionError("expected denial once pressure escalates")


# ---- LlamaIndex ----
def test_llamaindex_governed_tool():
    s = AgentGate(secret=b"k").session("bot", "pii")   # not admitted (no token)
    class T:
        name = "search"
        def call(self, q): return f"results for {q}"
    gov = llamaindex.govern_tool(s, T())
    try:
        gov.call("hi"); raise AssertionError("should deny")
    except IAIsoDenied as e:
        assert "not_admitted" in e.verdict.reason


# ---- Google ADK ----
def test_adk_callback_blocks_and_passes():
    s = AgentGate(secret=b"k").session("bot", "pii")   # not admitted
    cb = adk.before_tool_callback(s)
    class Tool: name = "shell"
    out = cb(tool=Tool(), args={"cmd": "rm -rf /"})
    assert out and out["status"] == "denied"
    s2 = admitted_session()
    assert adk.before_tool_callback(s2)(tool=Tool(), args={}) is None   # allow -> None


# ---- AutoGen ----
def test_autogen_governed_function():
    s = admitted_session()
    def add(a, b): return a + b
    gov = autogen.govern_function(s, add)
    assert gov.__name__ == "add" and gov(2, 3) == 5


# ---- Sidecar HTTP ----
def test_sidecar_http_allow_and_deny():
    gate = AgentGate(secret=None)
    handler = sidecar.make_handler(gate)
    from http.server import ThreadingHTTPServer
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    try:
        import json
        def post(body):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/guard",
                                         data=json.dumps(body).encode(), method="POST",
                                         headers={"Content-Type": "application/json"})
            try:
                r = urllib.request.urlopen(req); return r.status, json.loads(r.read())
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read())
        code, v = post({"principal": "bot", "domain": "search", "action": "web", "tool_calls": 1})
        assert code == 200 and v["allow"]
        # health
        assert urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz").status == 200
        # trip pressure
        denied = False
        for _ in range(60):
            code, v = post({"principal": "bot", "domain": "search", "action": "spin",
                            "tool_calls": 40, "depth": 5})
            if not v["allow"]:
                denied = True; break
        assert denied and code == 403
    finally:
        srv.shutdown()


# ---- Enterprise IdP (real RS256 token, Entra/Okta shape) ----
def _mint_rs256():
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, pub


def test_oidc_entra_token_verified_and_scope_mapped():
    import pytest
    jwt = pytest.importorskip("jwt")
    from iaiso_integrations.identity import OIDCConsentSource
    priv, pub = _mint_rs256()
    tenant = "contoso"
    issuer = f"https://login.microsoftonline.com/{tenant}/v2.0"
    aud = "api://agents"
    now = int(time.time())
    token = jwt.encode({"iss": issuer, "aud": aud, "sub": "agent-7", "exp": now + 300,
                        "scp": "agents.read", "groups": ["grp-pay-123"]},
                       priv, algorithm="RS256", headers={"kid": "k1"})
    src = OIDCConsentSource(issuer=issuer, audience=aud, public_keys={"k1": pub},
                            scope_claims=("scp", "groups"),
                            scope_map={"grp-pay-123": "agent.pay"})
    ok, reason, claims = src.verify(token, "agent.pay")       # group mapped to iaiso scope
    assert ok and reason == "ok" and claims["sub"] == "agent-7"
    ok2, reason2, _ = src.verify(token, "agent.admin")        # not granted
    assert not ok2 and reason2 == "scope_not_granted"

    # wire into the gate: a company Entra JWT admits the agent
    gate = AgentGate(consent_source=src)
    s = gate.session("agent-7", "payments", consent_token=token, required_scope="agent.pay")
    assert s.admitted
    assert not gate.session("agent-7", "payments", consent_token="bad", required_scope="agent.pay").admitted


def test_oidc_rejects_wrong_issuer_and_expired():
    import pytest
    jwt = pytest.importorskip("jwt")
    from iaiso_integrations.identity import OIDCConsentSource
    priv, pub = _mint_rs256()
    aud = "api://agents"
    src = OIDCConsentSource(issuer="https://login.microsoftonline.com/contoso/v2.0",
                            audience=aud, public_keys={"k1": pub})
    now = int(time.time())
    wrong = jwt.encode({"iss": "https://evil.example/v2.0", "aud": aud, "exp": now + 300},
                       priv, algorithm="RS256", headers={"kid": "k1"})
    assert not src.verify(wrong, "")[0]
    expired = jwt.encode({"iss": "https://login.microsoftonline.com/contoso/v2.0", "aud": aud,
                          "exp": now - 120}, priv, algorithm="RS256", headers={"kid": "k1"})  # beyond 30s leeway
    assert not src.verify(expired, "")[0]


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-q"]))

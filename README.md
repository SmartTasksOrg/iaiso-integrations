# iaiso-integrations

**Snap-in governance for AI agent frameworks — and for the IAIso Layer-0 governor.**

Adding IAIso to an agent stack should not mean rewriting agent code. This package puts a fail-closed
decision point — **consent + pressure + tamper-evident audit** — at each framework's *native
extension point*, and binds the Smart\* family into the Layer-0 governor through its own plugin hooks.
It uses the real IAIso SDK primitives when `iaiso` is installed, and a deterministic stdlib fallback
when it isn't, so behaviour is identical and testable everywhere.

Two directions, both through extension points that already exist:

### Outward — put IAIso into the agent (in-process, cooperating agent)

```python
from iaiso_integrations import AgentGate
gate = AgentGate(secret=b"...")                      # secret -> consent enforced (omit for open)
session = gate.session("agent-7", domain="payments", consent_token=tok)
```

**MCP** (the framework-agnostic wedge — one gate governs every agent that speaks MCP):

```python
from iaiso_integrations.adapters import mcp
disp = mcp.GovernedDispatcher(session, {"read_file": read_file_impl})
disp.dispatch("read_file", {"path": "notes.txt"})    # raises IAIsoDenied if denied
```

**LangChain / LangGraph** (native callbacks — attach and forget):

```python
from iaiso_integrations.adapters.langchain import IAIsoCallbackHandler
agent.run(..., callbacks=[IAIsoCallbackHandler(session)])   # gates every on_tool_start
```

### Inward — bind the family into the Layer-0 governor (out-of-process, non-cooperating agent)

```python
# drop this module into the governor's integrations/<name>/ slot; no core change
from iaiso_integrations.governor_plugins.consent_attest_plugin import make_plugin
register = make_plugin(attestor=hwguard.is_attested, consent_ok=consentsync.effective_ok)
```

It uses the governor's four-hook `register(reg)` contract (`on_admit`/`add_pressure`/`on_lifecycle`/
`on_event`), verified against the real `governor.integrations.plugins.PluginRegistry`.

## What it defends (OWASP Top 10 for Agentic Applications 2026)

| Control here | OWASP ASI risk |
|---|---|
| Every tool call gated (MCP / LangChain) | Tool Misuse |
| Pressure stops runaway tool/reasoning loops | Excessive Agency / Goal Hijack |
| Consent-scoped, fail-closed admission | Identity & Privilege Abuse |
| Governor plugin rejects the unattested | Rogue Agents |
| Attested-only admission + signed audit | Insecure Inter-Agent Communication |
| Tamper-evident audit sink | assurance / liability evidence (EU AI Act, ISO 42001) |

## Why it composes

The in-process gate and the out-of-process governor consume the **same signals** (tokens, tool calls,
depth) and the **same consent language**, so a decision made at the agent boundary and one made at the
sandbox boundary agree. The gate bounds a cooperating agent; the governor bounds one that isn't.

## CLI

```bash
iaiso-integrations selftest   # consent fail-closed + pressure escalation + audit
iaiso-integrations demo       # MCP dispatch allowed, then denied after a runaway loop
```

### More framework adapters (0.2.0) — all the same `guard()` shim

```python
from iaiso_integrations.adapters import crewai, llamaindex, adk, autogen
crewai.govern_tool(session, tool)                 # CrewAI _run / callable
llamaindex.govern_tool(session, tool)             # LlamaIndex .call
agent.before_tool_callback = adk.before_tool_callback(session)   # Google ADK
fn = autogen.govern_function(session, my_fn)      # AutoGen / AG2
```

### System level — sidecar (any language, over HTTP)

```python
from iaiso_integrations.adapters.sidecar import serve
serve(gate, port=8713)     # POST /guard {principal,domain,action,...} -> {allow,reason,obligations}
```
A Go/Rust/Node agent, an Envoy filter, or a K8s admission webhook gets the same decision with no
in-process SDK. Governance is owned by the platform, not the agent author.

### Enterprise identity — plug into the IdP you already run (`[oidc]` extra)

IAIso admission is "verify a scoped token," so it plugs straight into **Okta / Microsoft Entra ID /
Auth0 / any OIDC**: verify the IdP JWT (signature via JWKS, issuer/audience/expiry) and map its
`scp`/`roles`/`groups` claims onto IAIso authority.

```python
from iaiso_integrations.identity import entra, okta
src = entra(tenant_id="...", audience="api://agents")      # or okta(domain=..., audience=...)
gate = AgentGate(consent_source=src)
session = gate.session("agent-7", "payments", consent_token=bearer_jwt, required_scope="agent.pay")
```

Apache-2.0.

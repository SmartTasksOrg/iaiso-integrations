# iaiso-integrations — drop-in governance for MCP, LangChain, CrewAI & every agent framework

**A fail-closed gate at your framework's own tool-call hook: consent, pressure, and a tamper-evident audit — because guardrails that stop at the model don't stop the tool.**

```
pip install iaiso-integrations        # zero runtime dependencies · 21 tests green
```

Keywords: AI agent security · MCP governance · LangChain / CrewAI / LlamaIndex / AutoGen guardrails · tool-use authorization · prompt-injection blast-radius control · non-human identity · Okta / Microsoft Entra / OIDC for agents · fail-closed agent gate · runaway agent containment.

🏛 **Maps to:** NIST AC/SC · ISO 42001 · EU AI Act Art.14/15 — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

## 🔎 Symptoms you may be seeing

- Your **guardrails stop at the model**, not at the **tool call** where the damage happens.
- You have **no governance at your MCP / LangChain / CrewAI** tool boundary.
- An **agent looped and kept hammering tools** and nothing stopped it.
- Agents **act with over-scoped IdP tokens** (Okta / Entra) that nobody narrowed.
- A **prompt injection** turned into a real action because there was no gate between the model and the tool.

## 👥 Who this is for

AI platform engineers and app devs building agents · security teams reviewing agent autonomy · anyone who adopted MCP or an agent framework and now needs a governance seam without rewriting the agent.

## ⚠️  The problem

An agent that can call a tool can call the *wrong* tool, in a loop, with someone else's privileges — and you find out from the incident report. Controls that stop at the model are theater; the risk lives the instant the agent touches a tool.

```
  user ──▶ agent ──▶ 🔧 tool ──▶ 💥 your data · money · infra
                  └── no gate here  =  you are trusting the prompt
```

## 🔥  The risk ( OWASP Agentic Top 10, 2026 )

| if this happens … | threat | un-governed |
|---|---|:--:|
| tool misuse / goal hijack | ASI01 Goal Hijack | ✕ it runs |
| runaway loop / excessive agency | Excessive Agency | ✕ it burns |
| identity & privilege abuse | Identity & Privilege Abuse | ✕ over-scoped |
| rogue / unattested agent | ASI10 Rogue Agents | ✕ trusted |
| spoofed inter-agent message | ASI07 Inter-Agent Comms | ✕ accepted |

## ✅  The solution — one fail-closed decision point

```
  user ──▶ agent ──▶ 🔧 tool
                  │
                  └▶ IAIso gate ─┬─ consent in scope?    (Okta · Entra · OIDC)
                                 ├─ pressure under band? (fail-closed)
                                 └─ obligations + signed audit
                        ✓ ALLOW                 ✕ DENY  ← before anything runs
```

```python
from iaiso_integrations import AgentGate
gate    = AgentGate(secret=b"…")                       # or consent_source=entra(...)
session = gate.session("agent-7", domain="payments", consent_token=tok)
session.guard("charge_card", tool_calls=1)             # Verdict(allow=…, reason=…, obligations=…)
```

## 🔌  Snaps into your stack — native hook, one line

| your framework | the one line that governs it |
|---|---|
| **MCP** | `GovernedDispatcher(session, handlers).dispatch(name, args)` |
| **LangChain / LangGraph** | `callbacks=[IAIsoCallbackHandler(session)]` |
| **CrewAI** | `crewai.govern_tool(session, tool)` |
| **LlamaIndex** | `llamaindex.govern_tool(session, tool)` |
| **Google ADK** | `before_tool_callback = adk.before_tool_callback(session)` |
| **AutoGen / AG2** | `autogen.govern_function(session, fn)` |
| **any language** (sidecar) | `POST /guard` → Go · Rust · Node · Envoy · K8s webhook |
| **your IdP** | `AgentGate(consent_source=entra(tenant_id=…, audience=…))` |

### 🏢 Enterprise identity ( `pip install "iaiso-integrations[oidc]"` )

Verifies the Microsoft Entra / Okta / Auth0 / OIDC JWT via JWKS and maps its `scp`/`roles`/`groups` onto agent authority. Wrong issuer, bad signature, expired, or missing scope → **fail closed**.

## ▶  Reproduce *your* symptom in 60 seconds

```
python -m pytest tests/test_symptoms.py -q
python tests/test_symptoms.py
```
Watch a routine call allowed, a runaway loop denied with `pressure:escalate`, and an over-scoped token refused.

## 🔬  Proof

```
 ✓ pip install iaiso-integrations   zero runtime dependencies, imports out of the box
 ✓ 21 tests + symptom tests pass    incl. a real RS256 Entra token round-trip and the HTTP sidecar
 ✓ fail-closed everywhere           unknown · bad sig · expired · out-of-scope · over-pressure → DENY
 ✓ governor plugin verified         against the real governor PluginRegistry (no core change)
```

## 🧩 The rest of the stack — this is one control; the family is the moat

| the gap this package doesn't close alone | the sibling that does |
|---|---|
| the in-process engine it wraps | **iaiso** |
| the out-of-process governor | **iaiso-layer0-governor** |
| identity / attestation | **sf-smarthardwareguard** |
| authorization | **sf-smartdelegate** |

Closure is a property of the **stack** (24 installable packages + `iaiso-layer0-governor`, the out-of-process Layer-0 enforcer) plus the infra you run (egress proxy, the hypervisor/KVM host) — not of any single package.

Part of the IAIso family — the implementation layer; the family closes OWASP / NIST / ISO as a stack (see the stack section above). Apache-2.0.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.

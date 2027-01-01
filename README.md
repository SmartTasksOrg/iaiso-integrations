# iaiso-integrations — drop-in governance for MCP, LangChain, CrewAI & every agent framework

**A fail-closed gate at your framework's own tool-call hook: consent, pressure, and a tamper-evident audit — because guardrails that stop at the model don't stop the tool.**

```
pip install iaiso-integrations        # zero runtime dependencies · 21 tests green
```

Keywords: AI agent security · MCP governance · LangChain / CrewAI / LlamaIndex / AutoGen guardrails · tool-use authorization · prompt-injection blast-radius control · non-human identity · Okta / Microsoft Entra / OIDC for agents · fail-closed agent gate · runaway agent containment.

🏛 **Maps to:** NIST AC/SC · ISO 42001 · EU AI Act Art.14/15 — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

<!-- smarttasks-finder -->
## ðŸ§­ Which problem are you solving? â€” SmartTasks / IAIso system finder

SmartTasks / IAIso is a family of open-source **AI governance and safety** tools: they sit between your AI agents, LLMs
and the systems they touch, and enforce limits, consent, audit and human approval. If you arrived here from any of the
situations below, this table points you at the system that addresses it. Everything is Apache-2.0 and installable from
source; the Python pieces publish to PyPI.

**Are you dealing with any of these?**

| If you're seeing / worried aboutâ€¦ (AI Â· IT Â· infrastructure Â· security Â· OT) | The system that addresses it |
|---|---|
| **Runaway AI agents**, agents that ignore safety prompts, infinite tool-call loops, unbounded autonomous behaviour, agentic AI with no brakes | [IAIso framework](https://github.com/SmartTasksOrg/IAISO) Â· [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) |
| **Multi-agent / swarm** coordination risk, agents amplifying each other, cascading automation | [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Surprise LLM bills**, token-spend runaway, no per-agent cost cap, OpenAI/Anthropic/Bedrock cost control, FinOps for AI | [sf-smartllmcost](https://github.com/SmartTasksOrg/sf-smartllmcost) |
| **Prompt injection, jailbreaks**, tool-call abuse, untrusted content steering an agent | [sf-smartprompt](https://github.com/SmartTasksOrg/sf-smartprompt) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Secrets / PII leaking** into prompts, logs or uploads; data exfiltration by an agent; secret scanning | [sf-smartpangolin](https://github.com/SmartTasksOrg/sf-smartpangolin) |
| Needing a **human in the loop** â€” approvals for risky or irreversible actions, routed to Slack / Teams / email | [IAIso approvals + HITL](https://github.com/SmartTasksOrg/IAISO) |
| **Consent / identity / scope** for machine actions â€” OIDC, single-use tokens bound to an exact action | [sf-consentsync](https://github.com/SmartTasksOrg/sf-consentsync) |
| **OT / SCADA / ICS / industrial** exposure â€” agents touching PLCs, Modbus, OPC-UA, DNP3, IEC 61850, BACnet, EtherNet/IP, CNC machine tools | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smarthardwareguard](https://github.com/SmartTasksOrg/sf-smarthardwareguard) |
| **Network / infrastructure** device governance, automation reaching switches, routers, firewalls | [sf-smartnetguard](https://github.com/SmartTasksOrg/sf-smartnetguard) |
| **Automotive / vehicle / robotics** control safety (CAN, UDS, ROS 2 motion commands) | [sf-smartvehicleguard](https://github.com/SmartTasksOrg/sf-smartvehicleguard) Â· [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) |
| **GPU / compute / energy** runaway â€” GPU power and thermal limits, per-process energy, Kubernetes / cgroup resource caps, datacenter & edge compute | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [iaiso-layer0-governor](https://github.com/SmartTasksOrg/iaiso-layer0-governor) |
| **Compliance & audit** â€” EU AI Act, NIST AI RMF, ISO 42001, ISO 27001, SOC 2, GDPR, HIPAA, OWASP LLM/Agentic Top-10, MITRE ATLAS; a tamper-evident audit trail | [sf-smartstandard](https://github.com/SmartTasksOrg/sf-smartstandard) Â· [sf-smartpolicytranslator](https://github.com/SmartTasksOrg/sf-smartpolicytranslator) |
| **MCP / agent-framework** governance â€” LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Claude Agent SDK, Model Context Protocol | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smartgate](https://github.com/SmartTasksOrg/sf-smartgate) |
| **Reliability** â€” agent failover, canary rollout, circuit-breaking, safe routing and switchover | [sf-smartfallback](https://github.com/SmartTasksOrg/sf-smartfallback) Â· [sf-smartcanary](https://github.com/SmartTasksOrg/sf-smartcanary) Â· [sf-smartroute](https://github.com/SmartTasksOrg/sf-smartroute) Â· [sf-smartswitch](https://github.com/SmartTasksOrg/sf-smartswitch) |

**The common thread:** most AI safety "hopes" the model behaves. These tools make safety *mechanical* â€” measured limits,
consent bound to the exact action, fail-closed behaviour when signals go missing, and an audit trail â€” so an agent is
contained whether or not it cooperates. New here? Start with the [IAIso framework](https://github.com/SmartTasksOrg/IAISO)
for the model, then pick the system above that matches your angle. Full list: [SmartTasksOrg on GitHub](https://github.com/SmartTasksOrg).
<!-- /smarttasks-finder -->

<!-- smarttasks-stackmap -->
## ðŸ§± Where this fits in the stack

Position of **iaiso-integrations** in the SmartTasks / IAIso dependency graph, derived from the repos' own manifests. Full map: [dependency & link matrix](https://github.com/SmartTasksOrg/IAISO/blob/main/IAIso/DEPENDENCY_MATRIX.md).

**Supporting repos it depends on (upstream):** [IAISO](https://github.com/SmartTasksOrg/IAISO)

**Dependent repos that build on it (downstream):** none declared yet.

```mermaid
flowchart TD
  IAISO([IAISO]) --> iaiso_integrations
  iaiso_integrations([iaiso-integrations]):::self
  classDef self fill:#0b6,stroke:#073,color:#fff;
```
<!-- /smarttasks-stackmap -->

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

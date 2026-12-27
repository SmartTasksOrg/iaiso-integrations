"""Inward symbiosis: bind consent + attestation into the Layer-0 governor via its register() hooks.

Drop this module into the governor's `integrations/<name>/` slot (it exposes `register`). It adds an
admission veto that requires the principal to be BOTH attested (not a rogue/unknown agent) and
consented (holds authority for the domain), and forwards every Layer-0 event to a sink. No governor
core change — this is exactly the four-hook extension contract in governor/integrations/plugins.py.

Covers OWASP ASI: Rogue Agents (reject the unattested), Identity & Privilege Abuse (consent-bound
admission), Insecure Inter-Agent Communication (only attested principals get a lease).

`attestor(principal) -> bool` and `consent_ok(principal, domain) -> bool` are injected so this binds
to sf-smarthardwareguard / sf-consentsync when present, or to an allowlist in a demo.
"""
from __future__ import annotations


def make_plugin(attestor=None, consent_ok=None, event_sink=None):
    """Return a register(reg) callable wired to the given attestor/consent/sink."""
    attestor = attestor or (lambda principal: True)
    consent_ok = consent_ok or (lambda principal, domain: True)

    def register(reg):
        def admit_check(principal, domain, env_id, ctx):
            if not attestor(principal):
                return "not_attested"          # ASI10 rogue agent -> deny
            if not consent_ok(principal, domain):
                return "consent_denied"        # identity/privilege abuse -> deny
            return None
        reg.on_admit(admit_check)

        if event_sink is not None:
            def on_event(kind, data):
                try:
                    event_sink(kind, data)
                except Exception:
                    pass
            reg.on_event(on_event)

    return register


# A ready-to-drop demo: allowlist attestation + open consent. Replace the two callables in prod.
_ALLOWLISTED = {"trusted-agent", "ops"}


def register(reg):
    make_plugin(attestor=lambda p: p in _ALLOWLISTED)(reg)

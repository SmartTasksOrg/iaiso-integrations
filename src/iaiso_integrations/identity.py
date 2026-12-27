"""Enterprise identity: verify agent/user consent against the IdP a company already runs.

IAIso admission is "verify a scoped token," so it plugs straight into OIDC providers — Okta, Microsoft
Entra ID (Azure AD), Auth0, Ping, Google. This module verifies an IdP-issued JWT (signature via the
provider's JWKS, plus issuer/audience/expiry) and maps the IdP's `scope`/`roles`/`groups` claims onto
IAIso authority scopes, so the gate can bind an agent action to a real corporate identity and its
entitlements.

Requires the `oidc` extra (`pip install "iaiso-integrations[oidc]"` -> PyJWT[crypto]). The core gate
stays dependency-free; this is additive.

Usage:
    from iaiso_integrations.identity import entra, okta, OIDCConsentSource
    src = entra(tenant_id="...", audience="api://agents")      # or okta(domain=..., audience=...)
    gate = AgentGate(consent_source=src)
    session = gate.session("agent-7", "payments", consent_token=bearer_jwt)
"""
from __future__ import annotations

from dataclasses import dataclass, field

try:
    import jwt
    from jwt import PyJWKClient
    HAVE_JWT = True
except Exception:
    HAVE_JWT = False


def _scope_grants(held: str, required: str) -> bool:
    if held == required or held == "*":
        return True
    return held.endswith(".*") and required.startswith(held[:-1])


@dataclass
class OIDCConsentSource:
    """Verify an IdP JWT and map its claims to IAIso scopes.

    scope_claims: claim names to read entitlements from (space-delimited string or list).
    scope_map:    optional {idp_value: iaiso_scope} translation (e.g. an Entra group id -> "agent.pay").
    public_keys:  dict kid->PEM for offline verification/testing; else jwks_url is used.
    """
    issuer: str
    audience: str
    jwks_url: str | None = None
    algorithms: tuple = ("RS256", "ES256")
    scope_claims: tuple = ("scope", "scp", "roles", "groups")
    scope_map: dict = field(default_factory=dict)
    public_keys: dict = field(default_factory=dict)   # kid -> PEM (offline/testing)
    leeway: int = 30

    def _key_for(self, token: str):
        if self.public_keys:
            header = jwt.get_unverified_header(token)
            return self.public_keys.get(header.get("kid")) or next(iter(self.public_keys.values()))
        if self.jwks_url:
            return PyJWKClient(self.jwks_url).get_signing_key_from_jwt(token).key
        raise RuntimeError("no public_keys and no jwks_url configured")

    def _entitlements(self, claims: dict):
        out = set()
        for c in self.scope_claims:
            val = claims.get(c)
            if val is None:
                continue
            items = val.split() if isinstance(val, str) else list(val)
            for it in items:
                out.add(self.scope_map.get(it, it))
        return out

    def verify(self, token: str, required_scope: str) -> tuple:
        """Fail-closed. Returns (ok, reason, claims)."""
        if not HAVE_JWT:
            return False, "oidc_extra_not_installed", {}
        if not token:
            return False, "no_token", {}
        token = token[7:] if token.lower().startswith("bearer ") else token
        try:
            claims = jwt.decode(token, self._key_for(token), algorithms=list(self.algorithms),
                                audience=self.audience, issuer=self.issuer, leeway=self.leeway)
        except Exception as e:
            return False, f"invalid_token:{type(e).__name__}", {}
        if required_scope:
            ents = self._entitlements(claims)
            if not any(_scope_grants(s, required_scope) for s in ents):
                return False, "scope_not_granted", claims
        return True, "ok", claims


# ---- provider presets ---------------------------------------------------------------
def entra(tenant_id: str, audience: str, **kw) -> OIDCConsentSource:
    """Microsoft Entra ID (Azure AD) v2.0 endpoint."""
    return OIDCConsentSource(
        issuer=f"https://login.microsoftonline.com/{tenant_id}/v2.0",
        audience=audience,
        jwks_url=f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys",
        scope_claims=("scp", "roles", "groups"), **kw)


def okta(domain: str, audience: str, auth_server: str = "default", **kw) -> OIDCConsentSource:
    """Okta custom authorization server."""
    base = f"https://{domain}/oauth2/{auth_server}"
    return OIDCConsentSource(issuer=base, audience=audience, jwks_url=f"{base}/v1/keys",
                             scope_claims=("scp", "groups"), **kw)


def auth0(domain: str, audience: str, **kw) -> OIDCConsentSource:
    return OIDCConsentSource(issuer=f"https://{domain}/", audience=audience,
                             jwks_url=f"https://{domain}/.well-known/jwks.json",
                             scope_claims=("scope", "permissions"), **kw)


def generic_oidc(issuer: str, audience: str, jwks_url: str, **kw) -> OIDCConsentSource:
    return OIDCConsentSource(issuer=issuer, audience=audience, jwks_url=jwks_url, **kw)

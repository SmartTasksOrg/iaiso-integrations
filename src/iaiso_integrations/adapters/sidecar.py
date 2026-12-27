"""Sidecar adapter — a language-agnostic HTTP gate for the system/platform level.

Run this next to any agent (sidecar container, or a shared service) and gate actions over HTTP, so a
Go/Rust/Node agent — or a proxy, or a K8s admission webhook — gets the same IAIso decision without an
in-process SDK. Stdlib only (http.server); no framework dependency.

  POST /guard   {"principal","domain","action","tokens","tool_calls","depth","consent_token"}
             -> {"allow": bool, "reason": str, "pressure": float, "obligations": [...]}
  GET  /healthz -> {"ok": true}

Sessions are keyed by (principal, domain) so pressure accumulates across a conversation. Governance is
owned by the platform here, not the agent author — the split the field recommends.

Covers OWASP ASI: Tool Misuse, Excessive Agency, Identity & Privilege Abuse; works for non-Python agents.
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..gate import AgentGate


def make_handler(gate: AgentGate):
    sessions = {}

    def get_session(principal, domain, consent_token):
        key = (principal, domain)
        s = sessions.get(key)
        if s is None or consent_token is not None:
            s = gate.session(principal, domain, consent_token=consent_token)
            sessions[key] = s
        return s

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/healthz":
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/guard":
                return self._send(404, {"error": "not found"})
            try:
                n = int(self.headers.get("Content-Length", 0))
                req = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                return self._send(400, {"error": "bad json"})
            principal = req.get("principal", "")
            domain = req.get("domain", "")
            s = get_session(principal, domain, req.get("consent_token"))
            v = s.guard(req.get("action", "action"),
                        tokens=int(req.get("tokens", 0)),
                        tool_calls=int(req.get("tool_calls", 1)),
                        depth=int(req.get("depth", 0)),
                        context=req.get("context"),
                        required_scope=req.get("required_scope"))
            self._send(200 if v.allow else 403,
                       {"allow": v.allow, "reason": v.reason, "pressure": round(v.pressure, 4),
                        "obligations": v.obligations})

        def log_message(self, *a):  # quiet
            pass

    return Handler


def serve(gate: AgentGate = None, host: str = "0.0.0.0", port: int = 8713):
    gate = gate or AgentGate()
    httpd = ThreadingHTTPServer((host, port), make_handler(gate))
    print(f"iaiso sidecar gate on http://{host}:{port}  (POST /guard)")
    httpd.serve_forever()


if __name__ == "__main__":
    serve()

"""CLI: iaiso-integrations version | selftest | demo."""
from __future__ import annotations
import sys
from . import __version__, AgentGate
from ._fallback import issue_token
from .adapters import mcp


def _selftest() -> int:
    g = AgentGate(secret=b"k")
    tok = issue_token(b"k", "agent", ["agent.act"])
    s = g.session("agent", "payments", consent_token=tok)
    assert s.admitted, "valid consent should admit"
    assert not g.session("agent", "payments").admitted, "no consent must fail closed"
    tripped = any(not s.guard("loop", tool_calls=30, depth=4).allow for _ in range(40))
    assert tripped, "pressure must escalate under heavy use"
    print(f"selftest OK: consent fail-closed, pressure escalates, {len(g.sink.events)} audit events")
    return 0


def _demo() -> int:
    g = AgentGate(secret=None, audit="memory")
    s = g.session("assistant", "pii")
    d = mcp.GovernedDispatcher(s, {"read_file": lambda a: f"contents of {a.get('path')}"})
    print("allow:", d.dispatch("read_file", {"path": "notes.txt"}))
    for _ in range(60):
        s.guard("spin", tool_calls=40, depth=5)
    try:
        d.dispatch("read_file", {"path": "x"})
    except mcp.IAIsoDenied as e:
        print("denied after runaway tool use:", e.verdict.reason)
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv[0] if argv else "version"
    if cmd in ("version", "--version", "-V"):
        print(f"iaiso-integrations {__version__}"); return 0
    if cmd in ("selftest", "--selftest"):
        return _selftest()
    if cmd in ("demo", "--demo"):
        return _demo()
    print(__doc__); return 2


if __name__ == "__main__":
    raise SystemExit(main())

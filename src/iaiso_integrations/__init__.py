"""iaiso-integrations â€” snap-in governance for agent frameworks and the IAIso Layer-0 governor.

Outward adapters put IAIso at a framework's native extension point (no agent rewrite); the inward
governor plugin binds the Smart* family into the Layer-0 governor's register() hooks.
"""
from .gate import AgentGate, GateSession, Verdict

__all__ = ["AgentGate", "GateSession", "Verdict", "__version__"]
__version__ = "0.2.1"

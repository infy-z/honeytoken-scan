"""honeytoken-scan: fake-canary tripwires for AI agents.

Defensive only. Canaries are invented strings that grant access to
nothing; never register a real credential. Screen agent transcripts
and tool inputs before inference/tool execution; a hit denies and
alerts with a reference ID, never the canary value.
"""
from .models import Canary, Registry, ScanHit, ScanResult, generate_canary, validate_canary_value
from .scanner import screen_paths, screen_text

__version__ = "0.1.0"
__all__ = [
    "Canary",
    "Registry",
    "ScanHit",
    "ScanResult",
    "generate_canary",
    "validate_canary_value",
    "screen_paths",
    "screen_text",
    "__version__",
]

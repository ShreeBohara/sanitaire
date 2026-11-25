"""Sanitaire for IBM ContextForge: a plugin that makes every tool call, resource read and prompt
fetch a decision of a Sanitaire gateway, and reports what reaches each caller before it does.

ContextForge loads the plugin as ``sanitaire_contextforge.SanitairePlugin``. The client for
Sanitaire's decision API (`sanitaire_contextforge.client`) does not need ContextForge.
"""

from typing import Any

from sanitaire_contextforge.client import Decision, Sanitaire, SanitaireError

__all__ = ["Decision", "Sanitaire", "SanitaireError", "SanitairePlugin", "Settings"]


def __getattr__(name: str) -> Any:
    # The plugin needs ContextForge's plugin framework; the client does not.
    if name in ("SanitairePlugin", "Settings"):
        from sanitaire_contextforge import plugin

        return getattr(plugin, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

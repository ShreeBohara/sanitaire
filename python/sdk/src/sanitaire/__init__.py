"""Sanitaire Python SDK (pre-alpha).

- :class:`sanitaire.Kernel` runs the Rust provenance kernel in-process.
- :mod:`sanitaire.schema` holds the wire types, generated from the Rust definitions.

Framework adapters arrive in later phases (see ``docs/roadmap.md``).
"""

from sanitaire.kernel import Kernel, KernelError
from sanitaire.schema import (
    ApiRequest,
    ApiResponse,
    Checkpoint,
    Endorsement,
    Event,
    Hlc,
    KernelConfig,
    Label,
    LogEntry,
    Receipt,
    Seiqr,
    Verdict,
)

__all__ = [
    "ApiRequest",
    "ApiResponse",
    "Checkpoint",
    "Endorsement",
    "Event",
    "Hlc",
    "Kernel",
    "KernelConfig",
    "KernelError",
    "Label",
    "LogEntry",
    "Receipt",
    "Seiqr",
    "Verdict",
]

__version__ = "0.0.0"

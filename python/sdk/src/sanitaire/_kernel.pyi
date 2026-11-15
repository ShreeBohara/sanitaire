"""Type stubs for the native kernel module, built from ``crates/py``."""

__version__: str

class Kernel:
    """A provenance kernel. Construct it from a JSON ``KernelConfig``."""

    def __init__(self, config: str) -> None: ...
    def handle(self, request: str) -> str:
        """Handle a JSON ``ApiRequest`` and return a JSON ``ApiResponse``."""

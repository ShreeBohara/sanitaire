# sanitaire (Python SDK)

Pre-alpha. This package runs the Sanitaire provenance kernel in-process. The kernel is the Rust
crate `crates/kernel`, compiled into the extension module `sanitaire._kernel` by maturin. The
typed API uses Pydantic models generated from the same schema as the Rust types
(`sanitaire.schema`).

```python
from sanitaire import Kernel

kernel = Kernel(
    {
        "kernel": "spiffe://example.org/sanitaire/kernel",
        "episode": "demo",
    }
)
kernel.call({"op": "register_node", "node": "feed://issues/1", "kind": "feed"})
kernel.call({"op": "register_node", "node": "spiffe://example.org/agent/bot", "kind": "agent"})
events = kernel.call(
    {
        "op": "record_edge",
        "from": "feed://issues/1",
        "to": "spiffe://example.org/agent/bot",
        "kind": "reads",
        "label": {
            "integrity": "untrusted",
            "confidentiality": "public",
            "origins": ["feed://issues/1"],
            "endorsements": [],
        },
    }
)
# events.events: the edge, then the bot's move from susceptible to exposed (T1).
```

- `Kernel.handle(request)` returns the typed response, including error results.
- `Kernel.call(request)` raises `KernelError` instead of returning an error result.
- `Kernel.handle_json(text)` is the raw JSON boundary.

The kernel releases the interpreter while it works and serializes access to its state, so a
`Kernel` can be shared between threads, including on free-threaded Python.

Building from source needs a Rust toolchain; `uv sync` in the repository root builds the extension.
Do not edit `src/sanitaire/schema.py` by hand; run `just codegen` from the repository root.

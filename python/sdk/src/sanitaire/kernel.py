"""The typed Python API over the Rust kernel.

Requests and responses are the Pydantic models generated from the same JSON Schema as the Rust
types (:mod:`sanitaire.schema`), so the Python and Rust views of every message cannot drift.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import TypeAdapter

from sanitaire import _kernel
from sanitaire.schema import ApiRequest, ApiResponse, ErrorResult, KernelConfig

_REQUEST: TypeAdapter[ApiRequest] = TypeAdapter(ApiRequest)
_RESPONSE: TypeAdapter[ApiResponse] = TypeAdapter(ApiResponse)


class KernelError(Exception):
    """A request the kernel refused. The kernel's state is unchanged."""

    def __init__(self, error: ErrorResult) -> None:
        super().__init__(f"{error.code}: {error.message}")
        self.code = error.code
        self.message = error.message


class Kernel:
    """A provenance kernel running in-process.

    Every method is safe to call from several threads, including on free-threaded Python: the
    native kernel serializes access to its state and releases the interpreter while it works.
    """

    def __init__(self, config: KernelConfig | dict[str, Any]) -> None:
        model = KernelConfig.model_validate(config)
        self._native = _kernel.Kernel(model.model_dump_json(by_alias=True, exclude_none=True))

    def handle(self, request: ApiRequest | dict[str, Any]) -> ApiResponse:
        """Handle a request and return the typed response, including error results."""
        model = _REQUEST.validate_python(request)
        payload = _REQUEST.dump_json(model, by_alias=True, exclude_none=True).decode()
        return _RESPONSE.validate_json(self._native.handle(payload))

    def call(self, request: ApiRequest | dict[str, Any]) -> ApiResponse:
        """Like :meth:`handle`, but raise :class:`KernelError` instead of returning an error."""
        response = self.handle(request)
        if isinstance(response, ErrorResult):
            raise KernelError(response)
        return response

    def handle_json(self, request: str) -> str:
        """Handle a JSON request and return the JSON response, unvalidated on the Python side."""
        return self._native.handle(request)

    def handle_dict(self, request: dict[str, Any]) -> dict[str, Any]:
        """Handle a request given as plain JSON data and return plain JSON data."""
        return json.loads(self._native.handle(json.dumps(request)))

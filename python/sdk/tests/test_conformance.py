"""The Python binding must reproduce every conformance vector exactly, through both the raw JSON
boundary and the typed Pydantic API."""

import json
import threading
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from sanitaire import Kernel, KernelError
from sanitaire.schema import ApiResponse, DecisionResult, ErrorResult, TokenFactsResult, TokenResult

ROOT = Path(__file__).resolve().parents[3]
VECTORS = sorted((ROOT / "conformance" / "vectors").glob("*.json"))
RESPONSE = TypeAdapter(ApiResponse)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def config(seed: str = "05") -> dict:
    return {
        "kernel": "spiffe://example.org/sanitaire/kernel",
        "episode": "python",
        "clock": {"type": "manual", "start_ms": 1_794_000_000_000, "step_ms": 1},
        "key_seed": seed * 32,
        "policies": "",
        "trusted_kernels": [],
    }


def test_there_are_vectors() -> None:
    assert len(VECTORS) >= 4


@pytest.mark.parametrize("path", VECTORS, ids=lambda path: path.stem)
def test_raw_json_reproduces_the_vector(path: Path) -> None:
    vector = load(path)
    kernel = Kernel(vector["config"])
    for index, step in enumerate(vector["steps"]):
        assert kernel.handle_dict(step["request"]) == step["expect"], f"step {index}"


@pytest.mark.parametrize("path", VECTORS, ids=lambda path: path.stem)
def test_typed_api_reproduces_the_vector(path: Path) -> None:
    vector = load(path)
    kernel = Kernel(vector["config"])
    for index, step in enumerate(vector["steps"]):
        response = kernel.handle(step["request"])
        dumped = RESPONSE.dump_python(response, mode="json", by_alias=True, exclude_none=True)
        assert dumped == step["expect"], f"step {index}"


def test_tokens_round_trip_through_the_binding() -> None:
    kernel = Kernel(config())
    kernel.call({"op": "register_node", "node": "agent://a", "kind": "agent"})
    label = {
        "integrity": "untrusted",
        "confidentiality": "internal",
        "origins": ["feed://x"],
        "endorsements": [],
    }
    minted = kernel.call({"op": "mint_token", "subject": "agent://a", "label": label})
    assert isinstance(minted, TokenResult)
    verified = kernel.call({"op": "verify_token", "token": minted.token})
    assert isinstance(verified, TokenFactsResult)
    assert verified.facts.label.model_dump(mode="json") == label
    assert verified.facts.subject == "agent://a"


def test_errors_raise_from_call_and_return_from_handle() -> None:
    kernel = Kernel(config())
    request = {"op": "compartment", "node": "agent://nobody"}
    assert isinstance(kernel.handle(request), ErrorResult)
    with pytest.raises(KernelError, match="unknown_node"):
        kernel.call(request)


def test_malformed_json_is_an_error_result() -> None:
    kernel = Kernel(config())
    response = json.loads(kernel.handle_json("{not json"))
    assert response["result"] == "error"
    assert response["code"] == "invalid_request"


def test_an_invalid_config_raises() -> None:
    with pytest.raises(ValueError, match="key_seed"):
        Kernel({**config(), "key_seed": "zz"})


def test_concurrent_callers_are_serialized_safely() -> None:
    kernel = Kernel(config())
    kernel.call({"op": "register_node", "node": "agent://a", "kind": "agent"})
    kernel.call({"op": "register_node", "node": "tool://t", "kind": "tool"})
    request = {
        "op": "decide",
        "request": {"subject": "agent://a", "action": "call_tool", "resource": "tool://t"},
    }
    verdicts: list[str] = []

    def worker() -> None:
        for _ in range(200):
            response = kernel.call(request)
            assert isinstance(response, DecisionResult)
            verdicts.append(response.verdict)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(verdicts) == 1600
    log = kernel.call({"op": "log"})
    assert len(log.entries) == 2 + 1600
    assert [entry.seq for entry in log.entries] == list(range(1, 1603))

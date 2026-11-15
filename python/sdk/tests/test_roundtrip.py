"""Round-trip every Rust-generated fixture through the generated Pydantic models."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from pydantic import TypeAdapter, ValidationError

from sanitaire import schema

ROOT = Path(__file__).resolve().parents[3]
SCHEMA = json.loads((ROOT / "schemas" / "sanitaire.schema.json").read_text(encoding="utf-8"))
FIXTURES = sorted((ROOT / "fixtures").glob("*.json"))

DEFINITIONS: dict[str, tuple[str, TypeAdapter]] = {
    "event": ("Event", TypeAdapter(schema.Event)),
    "log_entry": ("LogEntry", TypeAdapter(schema.LogEntry)),
    "checkpoint": ("Checkpoint", TypeAdapter(schema.Checkpoint)),
    "receipt": ("Receipt", TypeAdapter(schema.Receipt)),
    "kernel_config": ("KernelConfig", TypeAdapter(schema.KernelConfig)),
    "api_request": ("ApiRequest", TypeAdapter(schema.ApiRequest)),
    "api_response": ("ApiResponse", TypeAdapter(schema.ApiResponse)),
}


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def definition_for(path: Path) -> tuple[str, TypeAdapter]:
    return DEFINITIONS[path.name.split(".")[0]]


def test_every_event_variant_has_a_fixture() -> None:
    variants = len(SCHEMA["$defs"]["EventBody"]["oneOf"])
    assert sum(1 for path in FIXTURES if path.name.startswith("event.")) == variants


@pytest.mark.parametrize("path", FIXTURES, ids=lambda path: path.name)
def test_fixture_matches_json_schema(path: Path) -> None:
    name, _ = definition_for(path)
    subschema = {
        "$schema": SCHEMA["$schema"],
        "$defs": SCHEMA["$defs"],
        "$ref": f"#/$defs/{name}",
    }
    Draft202012Validator(subschema).validate(load(path))


@pytest.mark.parametrize("path", FIXTURES, ids=lambda path: path.name)
def test_fixture_round_trips_through_pydantic(path: Path) -> None:
    _, adapter = definition_for(path)
    raw = load(path)
    value = adapter.validate_python(raw)
    assert adapter.dump_python(value, mode="json", by_alias=True, exclude_none=True) == raw


def test_unknown_fields_are_rejected() -> None:
    raw = load(ROOT / "fixtures" / "checkpoint.json")
    raw["surprise"] = 1
    with pytest.raises(ValidationError):
        schema.Checkpoint.model_validate(raw)


def test_wrong_event_type_is_rejected() -> None:
    raw = load(ROOT / "fixtures" / "event.decision.json")
    raw["body"]["type"] = "not_a_real_event"
    with pytest.raises(ValidationError):
        schema.Event.model_validate(raw)

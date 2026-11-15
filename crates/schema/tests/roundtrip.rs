//! Cross-checks the wire types, the generated JSON Schema, and the committed generated files.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{collections::BTreeSet, fs, path::PathBuf};

use sanitaire_schema::{
    ApiRequest, ApiResponse, Checkpoint, Event, KernelConfig, LogEntry, Receipt, SCHEMA_FILE,
    bundle_schema, fixtures, to_pretty_json,
};
use serde_json::{Value, json};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn definition_for(fixture: &str) -> &'static str {
    match fixture.split('.').next() {
        Some("event") => "Event",
        Some("log_entry") => "LogEntry",
        Some("checkpoint") => "Checkpoint",
        Some("receipt") => "Receipt",
        Some("kernel_config") => "KernelConfig",
        Some("api_request") => "ApiRequest",
        Some("api_response") => "ApiResponse",
        other => panic!("no definition for fixture prefix {other:?}"),
    }
}

fn round_trip(definition: &str, value: &Value) -> Value {
    let value = value.clone();
    match definition {
        "Event" => serde_json::to_value(serde_json::from_value::<Event>(value).unwrap()),
        "LogEntry" => serde_json::to_value(serde_json::from_value::<LogEntry>(value).unwrap()),
        "Checkpoint" => serde_json::to_value(serde_json::from_value::<Checkpoint>(value).unwrap()),
        "Receipt" => serde_json::to_value(serde_json::from_value::<Receipt>(value).unwrap()),
        "KernelConfig" => {
            serde_json::to_value(serde_json::from_value::<KernelConfig>(value).unwrap())
        }
        "ApiRequest" => serde_json::to_value(serde_json::from_value::<ApiRequest>(value).unwrap()),
        "ApiResponse" => {
            serde_json::to_value(serde_json::from_value::<ApiResponse>(value).unwrap())
        }
        other => panic!("unknown definition {other}"),
    }
    .unwrap()
}

#[test]
fn fixtures_cover_every_event_variant() {
    let schema = bundle_schema();
    let variants = schema["$defs"]["EventBody"]["oneOf"]
        .as_array()
        .expect("EventBody is a oneOf")
        .len();
    let event_fixtures = fixtures::all()
        .unwrap()
        .iter()
        .filter(|(name, _)| name.starts_with("event."))
        .count();
    assert_eq!(
        variants, event_fixtures,
        "add a fixture for every new event variant"
    );
}

#[test]
fn every_fixture_validates_against_the_schema() {
    let schema = bundle_schema();
    for (name, value) in fixtures::all().unwrap() {
        let definition = definition_for(name);
        let subschema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$defs": schema["$defs"],
            "$ref": format!("#/$defs/{definition}"),
        });
        let validator = jsonschema::validator_for(&subschema).unwrap();
        let errors: Vec<String> = validator
            .iter_errors(&value)
            .map(|e| e.to_string())
            .collect();
        assert!(
            errors.is_empty(),
            "{name} does not match {definition}: {errors:?}"
        );
    }
}

#[test]
fn every_fixture_round_trips_through_the_rust_types() {
    for (name, value) in fixtures::all().unwrap() {
        assert_eq!(round_trip(definition_for(name), &value), value, "{name}");
    }
}

#[test]
fn unknown_fields_are_rejected() {
    let (_, mut checkpoint) = fixtures::all()
        .unwrap()
        .into_iter()
        .find(|(name, _)| *name == "checkpoint")
        .unwrap();
    checkpoint["surprise"] = json!(1);
    assert!(serde_json::from_value::<Checkpoint>(checkpoint).is_err());
}

#[test]
fn committed_generated_files_are_current() {
    let root = repo_root();
    let schema_on_disk = fs::read_to_string(root.join("schemas").join(SCHEMA_FILE))
        .expect("schemas/ is missing: run `just codegen`");
    assert_eq!(
        schema_on_disk,
        to_pretty_json(&bundle_schema()).unwrap(),
        "schemas/{SCHEMA_FILE} is stale: run `just codegen`"
    );

    let fixtures = fixtures::all().unwrap();
    let expected: BTreeSet<String> = fixtures
        .iter()
        .map(|(name, _)| format!("{name}.json"))
        .collect();
    let on_disk: BTreeSet<String> = fs::read_dir(root.join("fixtures"))
        .expect("fixtures/ is missing: run `just codegen`")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".json"))
        .collect();
    assert_eq!(
        on_disk, expected,
        "fixture set is stale: run `just codegen`"
    );

    for (name, value) in fixtures {
        let text = fs::read_to_string(root.join("fixtures").join(format!("{name}.json"))).unwrap();
        assert_eq!(
            text,
            to_pretty_json(&value).unwrap(),
            "{name}.json is stale: run `just codegen`"
        );
    }
}

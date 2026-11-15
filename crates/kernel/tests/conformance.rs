//! The Rust kernel must reproduce every conformance vector exactly. The Python and Node bindings
//! run the same vectors (`python/sdk/tests/test_conformance.py`, `ts/kernel/test`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{fs, path::PathBuf};

use sanitaire_kernel::conformance::Vector;

fn vectors() -> Vec<Vector> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/vectors");
    let mut paths = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths
        .iter()
        .map(|path| serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap())
        .collect()
}

#[test]
fn every_vector_is_reproduced_exactly() {
    let vectors = vectors();
    assert!(vectors.len() >= 4);
    for vector in vectors {
        assert!(
            vector.steps.iter().all(|step| step.expect.is_some()),
            "{} is not filled",
            vector.name
        );
        let mismatches = vector.mismatches().unwrap();
        assert!(mismatches.is_empty(), "{}: {mismatches:#?}", vector.name);
    }
}

#[test]
fn the_json_boundary_gives_the_same_answers_as_the_typed_api() {
    for vector in vectors() {
        let mut kernel =
            sanitaire_kernel::Kernel::from_json(&serde_json::to_string(&vector.config).unwrap())
                .unwrap();
        for step in &vector.steps {
            let response = kernel.handle_json(&serde_json::to_string(&step.request).unwrap());
            let expected = serde_json::to_value(step.expect.as_ref().unwrap()).unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&response).unwrap(),
                expected
            );
        }
    }
}

//! Conformance vectors: documents that pin the kernel's observable behavior.
//!
//! A vector is a kernel configuration and a list of requests, each with the response it must
//! produce. The Rust kernel fills in the expected responses (`sanitaire conformance fill`); every
//! binding (Python, Node, WebAssembly) then replays the requests and must reproduce the responses
//! byte for byte after JSON parsing. Because events carry hybrid-logical-clock timestamps from a
//! manual clock and signatures are deterministic Ed25519, the responses are fully determined.
//!
//! A step may take request fields from earlier responses (`bind`), such as a delegation token
//! another step minted. Filling resolves them and writes the values into the request, so a
//! binding replays plain requests and never resolves anything itself. Delegation tokens are
//! reproducible from the key seed, so the filled values are stable.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use sanitaire_schema::{ApiRequest, ApiResponse, KernelConfig};

use crate::{Kernel, KernelError};

/// A conformance vector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vector {
    /// Short name; also the file stem.
    pub name: String,
    /// What the vector demonstrates.
    pub description: String,
    /// Configuration of the kernel under test. It must use a manual clock and a fixed key seed.
    pub config: KernelConfig,
    /// Requests in order, with their expected responses.
    pub steps: Vec<Step>,
}

/// One request and the response it must produce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// The request.
    pub request: ApiRequest,
    /// Request fields to take from earlier responses when the vector is filled: a JSON pointer
    /// into this request, mapped to `N/pointer`, the value at `/pointer` in step N's response.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bind: BTreeMap<String, String>,
    /// The expected response; absent until filled in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<ApiResponse>,
}

impl Vector {
    /// Replays the requests on a fresh kernel and returns the responses.
    ///
    /// # Errors
    /// Fails if the configuration is invalid or not deterministic.
    pub fn run(&self) -> Result<Vec<ApiResponse>, KernelError> {
        self.check_deterministic()?;
        let mut kernel = Kernel::new(self.config.clone())?;
        Ok(self
            .steps
            .iter()
            .map(|step| kernel.handle(step.request.clone()))
            .collect())
    }

    /// Resolves every step's bindings and sets its expected response to what the kernel
    /// produces now.
    ///
    /// # Errors
    /// Fails if the vector cannot be run or a binding does not resolve.
    pub fn fill(&mut self) -> Result<(), KernelError> {
        self.check_deterministic()?;
        let mut kernel = Kernel::new(self.config.clone())?;
        let mut responses: Vec<serde_json::Value> = Vec::new();
        for (index, step) in self.steps.iter_mut().enumerate() {
            if !step.bind.is_empty() {
                let mut request = serde_json::to_value(&step.request)?;
                for (target, source) in &step.bind {
                    let unresolved = || {
                        KernelError::InvalidRequest(format!(
                            "{}: step {index} binds {target} to {source}, which does not resolve",
                            self.name
                        ))
                    };
                    let (from, pointer) = source.split_once('/').ok_or_else(unresolved)?;
                    let value = from
                        .parse::<usize>()
                        .ok()
                        .filter(|from| *from < index)
                        .and_then(|from| responses[from].pointer(&format!("/{pointer}")))
                        .cloned()
                        .ok_or_else(unresolved)?;
                    *request.pointer_mut(target).ok_or_else(unresolved)? = value;
                }
                step.request = serde_json::from_value(request)?;
            }
            let response = kernel.handle(step.request.clone());
            responses.push(serde_json::to_value(&response)?);
            step.expect = Some(response);
        }
        Ok(())
    }

    fn check_deterministic(&self) -> Result<(), KernelError> {
        if self.config.key_seed.is_none()
            || self.config.clock == sanitaire_schema::ClockConfig::System
        {
            return Err(KernelError::InvalidRequest(format!(
                "vector {} must use a manual clock and a fixed key seed",
                self.name
            )));
        }
        Ok(())
    }

    /// Steps whose response differs from the expectation, as `(index, expected, actual)`.
    ///
    /// # Errors
    /// Fails if the vector cannot be run.
    pub fn mismatches(
        &self,
    ) -> Result<Vec<(usize, Option<ApiResponse>, ApiResponse)>, KernelError> {
        Ok(self
            .steps
            .iter()
            .zip(self.run()?)
            .enumerate()
            .filter(|(_, (step, actual))| step.expect.as_ref() != Some(actual))
            .map(|(index, (step, actual))| (index, step.expect.clone(), actual))
            .collect())
    }
}

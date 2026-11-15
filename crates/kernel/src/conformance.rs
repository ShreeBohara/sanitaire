//! Conformance vectors: documents that pin the kernel's observable behavior.
//!
//! A vector is a kernel configuration and a list of requests, each with the response it must
//! produce. The Rust kernel fills in the expected responses (`sanitaire conformance fill`); every
//! binding (Python, Node, WebAssembly) then replays the requests and must reproduce the responses
//! byte for byte after JSON parsing. Because events carry hybrid-logical-clock timestamps from a
//! manual clock and signatures are deterministic Ed25519, the responses are fully determined.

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
        if self.config.key_seed.is_none()
            || self.config.clock == sanitaire_schema::ClockConfig::System
        {
            return Err(KernelError::InvalidRequest(format!(
                "vector {} must use a manual clock and a fixed key seed",
                self.name
            )));
        }
        let mut kernel = Kernel::new(self.config.clone())?;
        Ok(self
            .steps
            .iter()
            .map(|step| kernel.handle(step.request.clone()))
            .collect())
    }

    /// Sets every step's expected response to what the kernel produces now.
    ///
    /// # Errors
    /// Fails if the vector cannot be run.
    pub fn fill(&mut self) -> Result<(), KernelError> {
        let responses = self.run()?;
        for (step, response) in self.steps.iter_mut().zip(responses) {
            step.expect = Some(response);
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

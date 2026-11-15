//! Node.js bindings for the Sanitaire kernel, built with napi-rs.
//!
//! The surface is deliberately tiny. A `Kernel` is built from a JSON `KernelConfig` and answers
//! JSON `ApiRequest`s with JSON `ApiResponse`s; the typed TypeScript API (`@sanitaire/kernel`) is a
//! thin layer over the types generated from the same schema. The kernel's state is guarded by a
//! mutex, and a panic is caught at the boundary and thrown as a JavaScript error instead of
//! aborting the process.

use std::sync::Mutex;

use napi::{Error, Result, Status};
use napi_derive::napi;
use sanitaire_kernel::Kernel as Inner;

/// A provenance kernel. Construct it from a JSON `KernelConfig`, then call `handle` with JSON
/// requests.
#[napi]
pub struct Kernel {
    inner: Mutex<Inner>,
}

#[napi]
impl Kernel {
    /// Builds a kernel from a JSON `KernelConfig`. Throws an `InvalidArg` error if the JSON is
    /// malformed or the kernel rejects the configuration.
    #[napi(constructor, catch_unwind)]
    pub fn new(config: String) -> Result<Self> {
        let inner = Inner::from_json(&config)
            .map_err(|error| Error::new(Status::InvalidArg, error.to_string()))?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    /// Handles a JSON `ApiRequest` and returns a JSON `ApiResponse`. Failures are reported in the
    /// response (`"result": "error"`), never thrown; it throws only if an earlier call panicked
    /// and poisoned the kernel's state.
    #[napi(catch_unwind)]
    pub fn handle(&self, request: String) -> Result<String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Error::new(Status::GenericFailure, "kernel state is poisoned"))?;
        Ok(inner.handle_json(&request))
    }
}

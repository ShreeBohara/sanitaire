//! Python bindings for the Sanitaire kernel: the `sanitaire._kernel` extension module.
//!
//! The surface is deliberately tiny. A `Kernel` is built from a JSON `KernelConfig` and answers
//! JSON `ApiRequest`s with JSON `ApiResponse`s; the typed Python API (`sanitaire.Kernel`) is a thin
//! layer over Pydantic models generated from the same schema. The kernel releases the interpreter
//! while it works and guards its state with a mutex, so the module is safe on free-threaded Python.

use std::sync::Mutex;

use pyo3::{
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
};
use sanitaire_kernel::Kernel as Inner;

/// A provenance kernel. Construct it from a JSON `KernelConfig`, then call `handle` with JSON
/// requests.
#[pyclass(frozen, module = "sanitaire._kernel")]
struct Kernel {
    inner: Mutex<Inner>,
}

#[pymethods]
impl Kernel {
    /// Builds a kernel from a JSON `KernelConfig`. Raises `ValueError` if it is invalid.
    #[new]
    fn new(config: &str) -> PyResult<Self> {
        let inner =
            Inner::from_json(config).map_err(|error| PyValueError::new_err(error.to_string()))?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    /// Handles a JSON `ApiRequest` and returns a JSON `ApiResponse`. Failures are reported in the
    /// response (`"result": "error"`), never raised.
    fn handle(&self, py: Python<'_>, request: &str) -> PyResult<String> {
        py.detach(|| {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| PyRuntimeError::new_err("kernel state is poisoned"))?;
            Ok(inner.handle_json(request))
        })
    }
}

/// The `sanitaire._kernel` module.
#[pymodule(gil_used = false)]
fn _kernel(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Kernel>()?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}

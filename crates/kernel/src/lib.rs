//! The Sanitaire provenance kernel.
//!
//! The kernel decides, in-process and in microseconds, whether an agent may act. It keeps:
//!
//! - a **contact graph** of who handed data to whom, with hybrid-logical-clock timestamps, and the
//!   earliest time exposure reached each node along time-respecting paths ([`graph`], §2, §5.2);
//! - each node's **compartment** (susceptible, exposed, infected, quarantined, recovered; §4);
//! - a **gate** that evaluates the normative sink rule as Cedar policies over label and graph facts
//!   ([`gate`], §6);
//! - a **hash-chained evidence log** with Ed25519 checkpoints ([`evidence`], §10);
//! - **provenance tokens** that carry labels across process boundaries as Biscuits ([`token`],
//!   §5.4).
//!
//! Everything is driven through [`Kernel`]: construct it from a
//! [`KernelConfig`](sanitaire_schema::KernelConfig) and call [`Kernel::handle`] with an
//! [`ApiRequest`](sanitaire_schema::ApiRequest). Section numbers (§) refer to
//! `specs/semantics/semantics-v0.1.md`.

mod blocks;
pub mod clock;
pub mod conformance;
pub mod delegation;
pub mod error;
pub mod evidence;
pub mod gate;
pub mod graph;
mod kernel;
pub mod label;
mod policy_text;
pub mod spiffe;
pub mod token;
pub mod value;

pub use error::KernelError;
pub use kernel::{Evaluation, Kernel, KernelBuilder, Ruling, Snapshot, Times};

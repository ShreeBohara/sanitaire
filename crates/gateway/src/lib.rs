//! `sanitaire gateway`: an MCP gateway and AuthZEN decision point that gates every call on
//! provenance, for callers that prove a SPIFFE identity (ADR-0018).
//!
//! The gateway serves each configured upstream MCP server at `/mcp/<name>` over Streamable HTTP.
//! Callers prove who they are with an X.509-SVID over mutual TLS or a JWT-SVID bearer token, and
//! exposure is keyed to that identity, not to a connection or session. One kernel holds every
//! caller, tool and server, so exposure spreads between agents wherever data does: through a
//! stateful server one agent writes and another reads. Every `tools/call` is a gate decision;
//! `tools/list` shows a caller only what it could be allowed to call; what an untrusted server
//! returns exposes the caller it reaches; blocked calls come back as tool errors (`isError`). The
//! same decisions are served to other gateways through the AuthZEN Authorization API. See
//! `docs/gateway.md`.

pub mod authzen;
pub mod config;
pub mod dev;
pub mod gate;
pub mod identity;
pub mod ledger;
pub mod mcp;
pub mod relay;
pub mod server;
pub mod sse;

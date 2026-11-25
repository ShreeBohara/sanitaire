//! `sanitaire agentgateway`: makes agentgateway an enforcement point of a Sanitaire gateway.
//!
//! agentgateway (v1.3.0 and later) sends MCP calls through remote guardrail processors: gRPC
//! servers that speak its ExtMcp protocol, and see each call before it is forwarded and its result
//! before it is returned. This crate is such a processor. It runs beside agentgateway and answers
//! each check by asking a Sanitaire gateway's decision API, as AuthZEN 1.0 evaluations and reports
//! of what reached each caller (ADR-0020). Sanitaire's verdicts are the gate's own, over the same
//! contact graph as every other route into it.
//!
//! ```yaml
//! # agentgateway's config.yaml
//! mcpGuardrails:
//!   processors:
//!   - kind: remote
//!     host: "127.0.0.1:9001"
//!     failureMode: failClosed
//!     metadata:
//!       caller: "jwt.sub"
//!     methods:
//!       "tools/call": full
//!       "resources/read": full
//!       "prompts/get": full
//!       "completion/complete": full
//! ```

pub mod adapter;
pub mod config;
pub mod ext_mcp;
pub mod grpc;
pub mod pdp;

use std::sync::Arc;

use bytes::Bytes;
use prost::Message as _;
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};

use crate::{
    adapter::Adapter,
    config::Config,
    ext_mcp::{McpRequest, McpResponse, SERVICE},
    grpc::{Code, Status},
};

impl grpc::Handler for Adapter {
    async fn call(&self, method: &str, message: Bytes) -> Result<Vec<u8>, Status> {
        match method {
            "CheckRequest" => {
                let request = McpRequest::decode(message)
                    .map_err(|error| Status::new(Code::InvalidArgument, error.to_string()))?;
                Ok(self.check_request(&request).await.encode_to_vec())
            }
            "CheckResponse" => {
                let response = McpResponse::decode(message)
                    .map_err(|error| Status::new(Code::InvalidArgument, error.to_string()))?;
                Ok(self.check_response(&response).await.encode_to_vec())
            }
            other => Err(Status::new(
                Code::Unimplemented,
                format!("ExtMcp has no method {other}"),
            )),
        }
    }
}

/// A running adapter.
#[derive(Debug)]
pub struct Running {
    /// Where it listens.
    pub addr: std::net::SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Running {
    /// Stops accepting calls and waits for those in progress.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// Starts the adapter on `listener`, or on the configured address.
///
/// # Errors
/// Fails if the adapter cannot be built or its address cannot be bound.
pub async fn start(config: Config, listener: Option<TcpListener>) -> Result<Running, String> {
    let listener = match listener {
        Some(listener) => listener,
        None => TcpListener::bind(config.listen)
            .await
            .map_err(|error| format!("{}: {error}", config.listen))?,
    };
    let addr = listener.local_addr().map_err(|error| error.to_string())?;
    let adapter = Arc::new(Adapter::new(config)?);
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(grpc::serve(listener, SERVICE, adapter, stopped));
    Ok(Running { addr, stop, task })
}

/// What a configuration would do, for `sanitaire agentgateway check`. Shows no secret.
#[must_use]
pub fn describe(config: &Config) -> String {
    let identity = match (&config.sanitaire.token_file, &config.sanitaire.cert) {
        (Some(file), _) => format!("the JWT-SVID in {}", file.display()),
        (None, Some(cert)) => format!("the X.509-SVID in {}", cert.display()),
        (None, None) => "no identity".to_owned(),
    };
    let mut text = format!(
        "ExtMcp for agentgateway on {} (h2c)\nasks {} as {identity}\ncallers are {}\n",
        config.listen, config.sanitaire.url, config.callers.subject
    );
    for (target, server) in &config.servers {
        text.push_str(&format!("target {target} is Sanitaire's server {server}\n"));
    }
    text
}

/// Serves until interrupted.
///
/// # Errors
/// Fails if the adapter cannot start.
pub fn run(config: Config) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let url = config.sanitaire.url.clone();
        let running = start(config, None).await?;
        eprintln!(
            "sanitaire agentgateway: ExtMcp on {} (h2c), asking {url}",
            running.addr
        );
        let _ = tokio::signal::ctrl_c().await;
        running.stop().await;
        Ok(())
    })
}

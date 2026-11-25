//! The gateway's HTTP server: who is calling, and the routes.
//!
//! | Route | What |
//! |---|---|
//! | `POST`, `GET`, `DELETE /mcp/<server>` | the MCP relay ([`crate::relay`]) |
//! | `GET /.well-known/oauth-protected-resource/mcp/<server>` | RFC 9728 metadata |
//! | `GET /.well-known/authzen-configuration` | AuthZEN metadata ([`crate::authzen`]) |
//! | `POST /access/v1/evaluation`, `POST /access/v1/evaluations` | AuthZEN decisions |
//! | `POST /sanitaire/v1/flows` | flows a policy enforcement point reports |
//! | `GET /sanitaire/v1/status`, `POST /sanitaire/v1/release` | operators |
//! | `GET /healthz` | liveness |
//!
//! Every route but the metadata and liveness needs a caller that proves a SPIFFE identity: an
//! X.509-SVID over mutual TLS, or a JWT-SVID as a bearer token whose audience is the gateway.

// Checks that fail return the response to send, which is large; boxing it buys nothing here.
#![allow(clippy::result_large_err)]

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    extract::{Path as UrlPath, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use ring::hmac;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use sanitaire_guard::store::Store;
use sanitaire_schema::{ClockConfig, KernelConfig, NodeId};
use serde_json::{Value, json};
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::JoinHandle,
};
use zeroize::Zeroizing;

use crate::{
    config::{Config, ServerConfig},
    credentials::{self, Credentials},
    gate::{Catalog, Gate},
    identity::{Bundle, Caller, Proof, SvidVerifier, TrustBundles, svid_id},
    mcp::Bounded,
};

/// The largest request body the gateway reads, in bytes.
pub const MAX_REQUEST: usize = 4 * 1024 * 1024;

/// How long a TLS handshake may take.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// Legacy sessions, tasks and relayed server requests remembered at once, each.
const BINDINGS: usize = 10_000;

/// Who is on the other end of a connection, as TLS established it.
#[derive(Debug, Clone, Default)]
pub struct Peer {
    /// The SPIFFE ID of the client's verified X.509-SVID, if it presented one.
    pub x509: Option<String>,
}

/// An upstream server the gateway relays to.
pub struct Upstream {
    /// Its name.
    pub name: String,
    /// Its configuration.
    pub config: ServerConfig,
    /// Its endpoint.
    pub url: String,
    /// The client that reaches it.
    pub client: reqwest::Client,
    /// The header and value the gateway authenticates with, if any.
    pub credential: Option<(String, Zeroizing<String>)>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("name", &self.name)
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

/// A legacy session, bound to the caller that opened it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBinding {
    /// The caller.
    pub caller: String,
    /// The server.
    pub server: String,
}

/// A task, bound to the caller whose call created it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskBinding {
    /// The caller.
    pub caller: String,
    /// The tool it runs.
    pub tool: String,
}

/// The gateway.
pub struct App {
    /// The configuration.
    pub config: Config,
    /// The decisions.
    pub gate: Arc<Gate>,
    /// The credentials the broker issues through the gateway.
    pub credentials: Arc<Credentials>,
    /// Trusted trust domains.
    pub bundles: Arc<TrustBundles>,
    /// Audiences a JWT-SVID may name.
    pub audiences: Vec<String>,
    /// Servers the gateway relays to.
    pub upstreams: BTreeMap<String, Arc<Upstream>>,
    /// Authenticates the `requestState`s the gateway hands out.
    pub state_key: hmac::Key,
    /// Legacy sessions, by id.
    pub sessions: Mutex<Bounded<SessionBinding>>,
    /// Tasks, by server and task id.
    pub tasks: Mutex<Bounded<TaskBinding>>,
    /// Server requests relayed to legacy clients, by session and request id: the caller that may
    /// answer each.
    pub relayed: Mutex<Bounded<String>>,
    /// The `Mcp-Param-*` headers each tool declares, by server and tool, from relayed listings.
    pub tool_headers: Mutex<Bounded<BTreeMap<String, String>>>,
    /// The public base URL.
    pub base_url: String,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl App {
    /// Builds the gateway from its configuration, with its state under `home`.
    ///
    /// # Errors
    /// Fails if a bundle, credential or policy file cannot be read, or the ledger cannot be
    /// opened.
    pub fn new(config: Config, home: &Path) -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let store = Store::new(home);
        let seed = store.key_seed()?;
        let bundles = load_bundles(&config)?;
        let kernel = kernel_config(&config, &seed)?;
        let gate = Arc::new(Gate::open(
            &config.gateway.name,
            store.gateway_dir(&config.gateway.name),
            kernel,
            Catalog::new(&config),
            config.gateway.require_delegation,
        )?);
        let credentials = Arc::new(Credentials::new(
            gate.clone(),
            credentials::open_broker(&config, home)?,
        )?);
        let mut upstreams = BTreeMap::new();
        for (name, server) in &config.servers {
            let Some(url) = &server.url else { continue };
            upstreams.insert(name.clone(), Arc::new(upstream(name, server, url)?));
        }
        let state_key = hmac::Key::new(
            hmac::HMAC_SHA256,
            sanitaire_kernel::evidence::sha256_hex(
                format!("sanitaire-gateway/request-state\n{seed}").as_bytes(),
            )
            .as_bytes(),
        );
        let scheme = if config.gateway.tls.is_some() {
            "https"
        } else {
            "http"
        };
        let base_url = config
            .public_url()
            .unwrap_or_else(|| format!("{scheme}://{}", config.gateway.listen));
        Ok(Self {
            audiences: config.audiences(),
            bundles: Arc::new(bundles),
            gate,
            credentials,
            upstreams,
            state_key,
            sessions: Mutex::new(Bounded::new(BINDINGS)),
            tasks: Mutex::new(Bounded::new(BINDINGS)),
            relayed: Mutex::new(Bounded::new(BINDINGS)),
            tool_headers: Mutex::new(Bounded::new(BINDINGS)),
            base_url,
            config,
        })
    }

    /// Who is calling: the SPIFFE ID of its X.509-SVID, or of its JWT-SVID bearer token. A client
    /// that presents both must name the same identity in each.
    ///
    /// # Errors
    /// Fails, with the reason, if the caller proves no identity.
    pub fn authenticate(&self, peer: &Peer, headers: &HeaderMap) -> Result<Caller, String> {
        let bearer = match headers.get(header::AUTHORIZATION) {
            None => None,
            Some(value) => {
                let value = value
                    .to_str()
                    .map_err(|_| "the Authorization header is not text".to_owned())?;
                let (scheme, token) = value
                    .split_once(' ')
                    .ok_or("the Authorization header is not a bearer token")?;
                if !scheme.eq_ignore_ascii_case("bearer") {
                    return Err("the Authorization header is not a bearer token".to_owned());
                }
                Some(token.trim())
            }
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        match (&peer.x509, bearer) {
            (Some(id), None) => Ok(Caller {
                id: id.clone(),
                proof: Proof::X509,
            }),
            (Some(id), Some(token)) => {
                let named = self.bundles.verify_jwt(token, &self.audiences, now)?;
                if named == *id {
                    Ok(Caller {
                        id: id.clone(),
                        proof: Proof::X509,
                    })
                } else {
                    Err(format!(
                        "the bearer token names {named}, but the client certificate names {id}"
                    ))
                }
            }
            (None, Some(token)) => Ok(Caller {
                id: self.bundles.verify_jwt(token, &self.audiences, now)?,
                proof: Proof::Jwt,
            }),
            (None, None) => {
                Err("present an X.509-SVID over mutual TLS or a JWT-SVID bearer token".to_owned())
            }
        }
    }

    /// Refuses a browser origin the configuration does not allow, against DNS rebinding.
    ///
    /// # Errors
    /// Fails with a 403 response.
    pub fn check_origin(&self, headers: &HeaderMap) -> Result<(), Response> {
        match headers.get(header::ORIGIN).map(HeaderValue::to_str) {
            None => Ok(()),
            Some(Ok(origin))
                if self
                    .config
                    .gateway
                    .allowed_origins
                    .iter()
                    .any(|allowed| allowed == origin) =>
            {
                Ok(())
            }
            Some(_) => Err(text(
                StatusCode::FORBIDDEN,
                "this origin may not call the gateway",
            )),
        }
    }

    /// The RFC 9728 metadata URL of a relayed server.
    #[must_use]
    pub fn resource_metadata(&self, server: &str) -> String {
        format!(
            "{}/.well-known/oauth-protected-resource/mcp/{server}",
            self.base_url
        )
    }

    /// A 401 for an MCP route, pointing at its protected resource metadata.
    #[must_use]
    pub fn unauthorized(&self, server: &str, why: &str) -> Response {
        let mut response = text(StatusCode::UNAUTHORIZED, why);
        if let Ok(value) = HeaderValue::from_str(&format!(
            "Bearer resource_metadata=\"{}\"",
            self.resource_metadata(server)
        )) {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, value);
        }
        response
    }

    /// Authenticates a caller of an operator route.
    fn operator(&self, peer: &Peer, headers: &HeaderMap) -> Result<Caller, Response> {
        let caller = self
            .authenticate(peer, headers)
            .map_err(|why| text(StatusCode::UNAUTHORIZED, &why))?;
        if self.config.admin.callers.contains(&caller.id) {
            Ok(caller)
        } else {
            Err(text(
                StatusCode::FORBIDDEN,
                &format!("{} is not an operator of this gateway", caller.id),
            ))
        }
    }
}

/// The bundles of the configured trust domains.
///
/// # Errors
/// Fails if a bundle cannot be read.
pub fn load_bundles(config: &Config) -> Result<TrustBundles, String> {
    let mut bundles = TrustBundles::default();
    for (domain, trust) in &config.trust_domains {
        let mut bundle = Bundle::default();
        if let Some(path) = &trust.bundle {
            bundle.add_jwks(path)?;
        }
        if let Some(path) = &trust.x509_bundle {
            bundle.add_x509_pem(path)?;
        }
        if let Some(path) = &trust.jwt_bundle {
            bundle.add_jwks(path)?;
        }
        bundles.insert(domain.clone(), bundle);
    }
    Ok(bundles)
}

/// The gateway's kernel configuration.
///
/// # Errors
/// Fails if the policy file cannot be read.
pub fn kernel_config(config: &Config, seed: &str) -> Result<KernelConfig, String> {
    let mut trust_domains = BTreeMap::new();
    let mut trusted_kernels = Vec::new();
    for (domain, trust) in &config.trust_domains {
        if !trust.kernels.is_empty() {
            trust_domains.insert(domain.clone(), trust.kernels.clone());
            trusted_kernels.extend(trust.kernels.iter().cloned());
        }
    }
    trusted_kernels.sort();
    trusted_kernels.dedup();
    let policies = match &config.gateway.policies {
        Some(path) => {
            std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?
        }
        None => String::new(),
    };
    Ok(KernelConfig {
        kernel: NodeId(config.gateway.id.clone()),
        episode: format!("gateway/{}", config.gateway.name),
        clock: ClockConfig::System,
        key_seed: Some(seed.to_owned()),
        policies,
        trusted_kernels,
        trust_domains,
    })
}

/// What a configuration would serve, for `sanitaire gateway check`: every file it names is read
/// and every credential's source checked, and nothing secret is shown.
///
/// # Errors
/// Fails if a bundle, credential or policy cannot be read, or the policies do not check.
pub fn describe(config: &Config, home: &Path) -> Result<String, String> {
    let store = Store::new(home);
    let kernel = sanitaire_kernel::Kernel::new(kernel_config(config, &store.key_seed()?)?)
        .map_err(|error| format!("the policies do not check: {error}"))?;
    let token_key = kernel.info().map_err(|error| error.to_string())?.token_key;
    let bundles = load_bundles(config)?;
    for (name, server) in &config.servers {
        if let Some(url) = &server.url {
            upstream(name, server, url)?;
        }
    }
    let broker = credentials::open_broker(config, home)?;
    let gateway = &config.gateway;
    let tls = match &gateway.tls {
        Some(tls) if tls.require_client_cert => "TLS, X.509-SVID required",
        Some(_) => "TLS, X.509-SVID or JWT-SVID",
        None => "plain HTTP on loopback, JWT-SVID",
    };
    let mut out = format!(
        "gateway {} on {} ({tls})\nstate: {}\ntoken key: {token_key}\n  (name it under kernels in another kernel's trust domain to trust this gateway's delegations)\n",
        gateway.id,
        gateway.listen,
        store.gateway_dir(&gateway.name).display(),
    );
    out.push_str("trust domains:\n");
    for domain in config.trust_domains.keys() {
        out.push_str(&format!("  {domain}: {}\n", bundles.summary(domain)));
    }
    out.push_str("servers:\n");
    for (name, server) in &config.servers {
        let route = match &server.url {
            Some(url) => format!("/mcp/{name} -> {url}"),
            None => format!("{name} (labels for AuthZEN only)"),
        };
        out.push_str(&format!(
            "  {route}: results {}, {}, tools {} unless listed ({} listed), input {:?}{}\n",
            wire_name(&server.integrity),
            if server.stateful {
                "stateful"
            } else {
                "stateless"
            },
            wire_name(&server.sensitivity),
            server.tools.len(),
            server.input,
            match &server.credential {
                Some(source) => match &source.broker {
                    Some(name) => format!(", each caller's own {name} from the broker"),
                    None => ", gateway credential".to_owned(),
                },
                None => String::new(),
            },
        ));
    }
    match &broker {
        Some(broker) => out.push_str(&format!(
            "broker: {} credential{} configured; token exchange at /oauth2/token for {:?}\n",
            broker.config().credentials.len(),
            if broker.config().credentials.len() == 1 {
                ""
            } else {
                "s"
            },
            config.broker.exchange,
        )),
        None => out.push_str("broker: not configured\n"),
    }
    out.push_str(&format!(
        "AuthZEN clients: {:?}\noperators: {:?}\n",
        config.authzen.clients, config.admin.callers
    ));
    Ok(out)
}

/// A value's name as the configuration spells it, such as `untrusted`.
fn wire_name(value: &impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Runs the gateway described by `config`, with its state under `home`, until it is interrupted.
///
/// # Errors
/// Fails if it cannot start.
pub fn serve(config: Config, home: &Path) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let app = App::new(config, home)?;
        run(app).await
    })
}

fn upstream(name: &str, server: &ServerConfig, url: &str) -> Result<Upstream, String> {
    // The HTTP client uses whichever crypto provider the process installed: install ring once,
    // here, so every path that builds a client has one.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .no_proxy();
    if let Some(path) = &server.ca {
        let pem = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        builder = builder.tls_certs_only(certs);
    }
    let client = builder
        .build()
        .map_err(|error| format!("server {name}: {error}"))?;
    let credential = match &server.credential {
        // Issued to each caller by the broker, when it calls.
        None => None,
        Some(source) if source.broker.is_some() => None,
        Some(source) => {
            let secret = match (&source.env, &source.file) {
                (Some(variable), _) => std::env::var(variable).map_err(|_| {
                    format!("server {name}: environment variable {variable} is not set")
                })?,
                (None, Some(path)) => std::fs::read_to_string(path)
                    .map_err(|error| format!("server {name}: {}: {error}", path.display()))?
                    .trim()
                    .to_owned(),
                (None, None) => return Err(format!("server {name}: its credential has no source")),
            };
            let value = Zeroizing::new(format!("{}{secret}", source.prefix));
            HeaderValue::from_str(&value).map_err(|_| {
                format!("server {name}: its credential is not a valid header value")
            })?;
            Some((source.header.to_ascii_lowercase(), value))
        }
    };
    Ok(Upstream {
        name: name.to_owned(),
        config: server.clone(),
        url: url.to_owned(),
        client,
        credential,
    })
}

/// A plain-text response.
#[must_use]
pub fn text(status: StatusCode, message: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        message.to_owned(),
    )
        .into_response()
}

/// A JSON response.
#[must_use]
pub fn json_response(status: StatusCode, value: &Value) -> Response {
    let mut response = (status, Json(value.clone())).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The router.
pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route(
            "/mcp/{server}",
            post(crate::relay::post)
                .get(crate::relay::get)
                .delete(crate::relay::delete),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp/{server}",
            get(protected_resource),
        )
        .route(
            "/.well-known/authzen-configuration",
            get(crate::authzen::metadata),
        )
        .route("/access/v1/evaluation", post(crate::authzen::evaluation))
        .route("/access/v1/evaluations", post(crate::authzen::evaluations))
        .route("/sanitaire/v1/flows", post(crate::authzen::flows))
        .route("/sanitaire/v1/status", get(status))
        .route("/sanitaire/v1/release", post(release))
        .route("/sanitaire/v1/pins/reset", post(reset_pins))
        .route("/oauth2/token", post(crate::exchange::token))
        .route("/healthz", get(|| async { "ok" }))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST))
        .with_state(app)
}

async fn protected_resource(
    State(app): State<Arc<App>>,
    UrlPath(server): UrlPath<String>,
) -> Response {
    if !app.upstreams.contains_key(&server) {
        return text(StatusCode::NOT_FOUND, "no such server");
    }
    json_response(
        StatusCode::OK,
        &json!({
            "resource": format!("{}/mcp/{server}", app.base_url),
            "resource_name": format!("{server}, through the Sanitaire gateway"),
            "bearer_methods_supported": ["header"],
            "sanitaire_identity": format!(
                "present an X.509-SVID over mutual TLS, or a JWT-SVID whose audience is {}",
                app.config.gateway.id
            ),
        }),
    )
}

async fn status(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = app.operator(&peer, &headers) {
        return response;
    }
    match app.gate.status() {
        Ok(mut status) => {
            status["credentials"] = app.credentials.status();
            json_response(StatusCode::OK, &status)
        }
        Err(why) => text(StatusCode::INTERNAL_SERVER_ERROR, &why),
    }
}

async fn release(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let operator = match app.operator(&peer, &headers) {
        Ok(operator) => operator,
        Err(response) => return response,
    };
    let Some(node) = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|body| body["node"].as_str().map(str::to_owned))
    else {
        return text(
            StatusCode::BAD_REQUEST,
            "the body is {\"node\": \"<agent>\"}",
        );
    };
    match app.gate.release(&NodeId(node.clone()), &operator.id) {
        Ok(released) => json_response(
            StatusCode::OK,
            &json!({ "node": node, "released": released }),
        ),
        Err(why) => text(StatusCode::BAD_REQUEST, &why),
    }
}

async fn reset_pins(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = app.operator(&peer, &headers) {
        return response;
    }
    let Some(server) = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|body| body["server"].as_str().map(str::to_owned))
    else {
        return text(
            StatusCode::BAD_REQUEST,
            "the body is {\"server\": \"<name>\"}",
        );
    };
    if !app.config.servers.contains_key(&server) {
        return text(StatusCode::NOT_FOUND, "no such server");
    }
    match app.gate.reset_pins(&server) {
        Ok(()) => json_response(StatusCode::OK, &json!({ "server": server, "reset": true })),
        Err(why) => text(StatusCode::INTERNAL_SERVER_ERROR, &why),
    }
}

/// A running gateway.
#[derive(Debug)]
pub struct Running {
    /// Where it listens.
    pub addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    quit: watch::Sender<bool>,
    revocations: JoinHandle<()>,
}

impl Running {
    /// Stops accepting connections and revoking, and waits for both to end: then nothing holds
    /// the gateway's state any longer.
    pub async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = self.quit.send(true);
        let _ = (&mut self.task).await;
        let _ = (&mut self.revocations).await;
    }
}

/// Starts the gateway on `listener`, or on the configured address.
///
/// # Errors
/// Fails if the gateway cannot be built or its address cannot be bound.
pub async fn start(app: App, listener: Option<TcpListener>) -> Result<Running, String> {
    let tls = match &app.config.gateway.tls {
        Some(tls) => {
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&tls.cert)
                .map_err(|error| format!("{}: {error}", tls.cert.display()))?
                .collect::<Result<_, _>>()
                .map_err(|error| format!("{}: {error}", tls.cert.display()))?;
            let key = PrivateKeyDer::from_pem_file(&tls.key)
                .map_err(|error| format!("{}: {error}", tls.key.display()))?;
            let verifier = SvidVerifier::new(app.bundles.clone(), tls.require_client_cert);
            let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_client_cert_verifier(Arc::new(verifier))
            .with_single_cert(chain, key)
            .map_err(|error| format!("the gateway's TLS identity: {error}"))?;
            server.alpn_protocols = vec![b"http/1.1".to_vec()];
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(server)))
        }
        None => None,
    };
    let listener = match listener {
        Some(listener) => listener,
        None => TcpListener::bind(app.config.gateway.listen)
            .await
            .map_err(|error| format!("{}: {error}", app.config.gateway.listen))?,
    };
    let addr = listener.local_addr().map_err(|error| error.to_string())?;
    let mut app = app;
    if app.config.public_url().is_none() {
        let scheme = if tls.is_some() { "https" } else { "http" };
        app.base_url = format!("{scheme}://{addr}");
    }
    let (quit, quitting) = watch::channel(false);
    let revocations = tokio::spawn(app.credentials.clone().revocations(quitting));
    let router = router(Arc::new(app));
    let (stop, mut stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { continue };
                    let tls = tls.clone();
                    let router = router.clone();
                    // Reap the connections that have ended.
                    while connections.try_join_next().is_some() {}
                    connections.spawn(async move {
                        match tls {
                            Some(acceptor) => {
                                let Ok(Ok(stream)) =
                                    tokio::time::timeout(HANDSHAKE, acceptor.accept(tcp)).await
                                else {
                                    return;
                                };
                                let x509 = stream
                                    .get_ref()
                                    .1
                                    .peer_certificates()
                                    .and_then(<[_]>::first)
                                    .and_then(|cert| svid_id(cert).ok());
                                serve_connection(TokioIo::new(stream), router, Peer { x509 }).await;
                            }
                            None => serve_connection(TokioIo::new(tcp), router, Peer::default()).await,
                        }
                    });
                }
                _ = &mut stopped => break,
            }
        }
        // Stopping ends every connection, so nothing holds the gateway's state any longer.
        connections.shutdown().await;
    });
    Ok(Running {
        addr,
        stop: Some(stop),
        task,
        quit,
        revocations,
    })
}

async fn serve_connection<I>(io: TokioIo<I>, router: Router, peer: Peer)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = TowerToHyperService::new(router.layer(Extension(peer)));
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(io, service)
        .await;
}

/// Runs the gateway until it is interrupted.
///
/// # Errors
/// Fails if it cannot start.
pub async fn run(app: App) -> Result<(), String> {
    let running = start(app, None).await?;
    eprintln!("sanitaire gateway: listening on {}", running.addr);
    let _ = tokio::signal::ctrl_c().await;
    running.stop().await;
    Ok(())
}

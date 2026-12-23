//! Mock GitHub and OpenBao servers that keep real state (live and revoked tokens), check the
//! App's JWT signature, and can misbehave on purpose: revoke slowly, never revoke, grant more
//! than asked, or refuse lookups. Plus a fixture with a guard session to issue credentials to.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    dead_code,
    unreachable_pub,
    missing_docs
)]

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use sanitaire_broker::{BrokerRevoker, jwt};
use sanitaire_guard::{Env, Rendered, Revoker, run_hook_with};
use serde_json::{Value, json};

/// Checks something the product does within a set time, which a busy machine can miss: up to three
/// times, each from the start.
pub fn within_three_tries(attempt: impl Fn() -> Result<(), String>) {
    let mut missed = Vec::new();
    for _ in 0..3 {
        match attempt() {
            Ok(()) => return,
            Err(why) => missed.push(why),
        }
    }
    panic!("three times: {missed:?}");
}

/// Calls hooks of `session` that read nothing until `done`. Each has only a second for what other
/// sessions left open, and the call after one that got nowhere does not try.
pub fn call_until(fixture: &Fixture, session: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() && Instant::now() < deadline {
        fixture.hook(session, "Stop", &json!({ "stop_hook_active": false }));
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A request as the mock saw it.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl Request {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }

    pub fn bearer(&self) -> Option<&str> {
        self.headers
            .get("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
    }
}

type Handler = dyn Fn(&Request) -> (u16, Value) + Send + Sync;

/// A tiny HTTP/1.1 server on a loopback port.
pub struct Server {
    pub url: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    pub log: Arc<Mutex<Vec<Request>>>,
}

impl Server {
    pub fn start(handler: Arc<Handler>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(Vec::new()));
        let (stopping, requests) = (stop.clone(), log.clone());
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                // Each on its own, so that one slow answer holds up no other.
                let (handler, requests) = (handler.clone(), requests.clone());
                std::thread::spawn(move || serve(stream, &*handler, &requests));
            }
        });
        Self {
            url,
            stop,
            thread: Some(thread),
            log,
        }
    }

    pub fn requests(&self) -> Vec<Request> {
        self.log.lock().unwrap().clone()
    }

    pub fn count(&self, method: &str, path_prefix: &str) -> usize {
        self.requests()
            .iter()
            .filter(|request| request.method == method && request.path.starts_with(path_prefix))
            .count()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.url.trim_start_matches("http://"));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve(stream: TcpStream, handler: &Handler, log: &Mutex<Vec<Request>>) -> Option<()> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next()?.to_owned(), parts.next()?.to_owned());
    let mut headers = BTreeMap::new();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).ok()?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let length: usize = headers
        .get("content-length")
        .and_then(|length| length.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    let request = Request {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    let (status, value) = handler(&request);
    log.lock().unwrap().push(request);
    let text = if status == 204 {
        String::new()
    } else {
        value.to_string()
    };
    let mut stream = stream;
    let _ = write!(
        stream,
        "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    stream.flush().ok()
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::getrandom(&mut buffer).unwrap();
    hex::encode(buffer)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn rfc3339(secs: u64) -> String {
    // Civil from days (Howard Hinnant), for expires_at.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

// ----- GitHub ---------------------------------------------------------------------------------

pub const APP_ID: &str = "123456";
pub const INSTALLATION: u64 = 7;

#[derive(Debug, Clone)]
pub struct GitHubToken {
    pub permissions: BTreeMap<String, String>,
    pub repositories: Vec<String>,
    pub revoked: bool,
    /// Probes that still succeed after revocation (propagation delay).
    pub lag: usize,
}

#[derive(Debug, Default)]
pub struct GitHubState {
    pub tokens: BTreeMap<String, GitHubToken>,
    /// Probes a revoked token keeps passing.
    pub lag: usize,
    /// Accept revocations but keep the token working.
    pub ignore_revoke: bool,
    /// Grant `administration = write` on top of what was asked.
    pub grant_extra: bool,
    /// Answer every probe with this status and words that are not GitHub's own for a dead token.
    pub probe_status: Option<u16>,
    /// Answer every request with this, as a proxy in front of GitHub does.
    pub intercepted: Option<(u16, Value)>,
    /// Refuse the App a look at its own installation.
    pub hide_installation: bool,
    /// JWTs that failed verification.
    pub bad_jwts: usize,
    /// Answer this many revocations with `503`.
    pub fail_revokes: usize,
}

/// Something that happens once.
pub type Once = Box<dyn FnOnce() + Send>;

pub struct MockGitHub {
    pub server: Server,
    pub state: Arc<Mutex<GitHubState>>,
    /// What happens while GitHub mints the next token.
    pub at_mint: Arc<Mutex<Option<Once>>>,
}

impl MockGitHub {
    pub fn start() -> Self {
        let public = jwt::AppKey::from_pem(TEST_KEY).unwrap().public_der();
        let state = Arc::new(Mutex::new(GitHubState::default()));
        let shared = state.clone();
        let at_mint: Arc<Mutex<Option<Once>>> = Arc::default();
        let minting = at_mint.clone();
        let handler: Arc<Handler> = Arc::new(move |request: &Request| {
            if request.path.ends_with("/access_tokens") {
                let happens = minting.lock().unwrap().take();
                if let Some(happens) = happens {
                    happens();
                }
            }
            let mut state = shared.lock().unwrap();
            if request.method == "DELETE" && state.fail_revokes > 0 {
                state.fail_revokes -= 1;
                return (503, json!({ "message": "unavailable" }));
            }
            github(&mut state, &public, request)
        });
        Self {
            server: Server::start(handler),
            state,
            at_mint,
        }
    }

    pub fn live_tokens(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .tokens
            .values()
            .filter(|token| !token.revoked)
            .count()
    }
}

fn installation_permissions() -> BTreeMap<String, String> {
    [
        ("contents", "write"),
        ("pull_requests", "write"),
        ("metadata", "read"),
    ]
    .into_iter()
    .map(|(name, level)| (name.to_owned(), level.to_owned()))
    .collect()
}

fn verify_jwt(token: &str, public: &[u8]) -> Result<(), String> {
    let mut parts = token.split('.');
    let (header, claims, signature) = (
        parts.next().ok_or("no header")?,
        parts.next().ok_or("no claims")?,
        parts.next().ok_or("no signature")?,
    );
    let header: Value = serde_json::from_slice(&jwt::decode(header)?).map_err(|e| e.to_string())?;
    if header["alg"] != "RS256" {
        return Err("alg is not RS256".to_owned());
    }
    let claims: Value = serde_json::from_slice(&jwt::decode(claims)?).map_err(|e| e.to_string())?;
    let input = format!(
        "{}.{}",
        token.split('.').next().unwrap(),
        token.split('.').nth(1).unwrap()
    );
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public)
        .verify(input.as_bytes(), &jwt::decode(signature)?)
        .map_err(|_| "bad signature".to_owned())?;
    let (iat, exp) = (
        claims["iat"].as_u64().ok_or("no iat")?,
        claims["exp"].as_u64().ok_or("no exp")?,
    );
    let now = now_secs();
    if claims["iss"] != APP_ID || exp <= now || iat > now || exp - iat > 600 {
        return Err(format!("bad claims {claims}"));
    }
    Ok(())
}

fn rank(level: &str) -> u8 {
    match level {
        "read" => 1,
        "write" => 2,
        "admin" => 3,
        _ => 0,
    }
}

fn bad_credentials() -> (u16, Value) {
    (
        401,
        json!({ "message": "Bad credentials", "documentation_url": "https://docs.github.com/rest" }),
    )
}

fn github(state: &mut GitHubState, public: &[u8], request: &Request) -> (u16, Value) {
    if let Some(answer) = &state.intercepted {
        return answer.clone();
    }
    let path = request.path.split('?').next().unwrap_or_default();
    match (request.method.as_str(), path) {
        ("POST", p) if p == format!("/app/installations/{INSTALLATION}/access_tokens") => {
            if let Err(error) = request
                .bearer()
                .ok_or("no bearer".to_owned())
                .and_then(|jwt| verify_jwt(jwt, public))
            {
                state.bad_jwts += 1;
                return (
                    401,
                    json!({ "message": format!("A JSON web token could not be decoded: {error}") }),
                );
            }
            let body = request.json();
            let allowed = installation_permissions();
            let mut permissions = BTreeMap::new();
            for (name, level) in body["permissions"].as_object().into_iter().flatten() {
                let level = level.as_str().unwrap_or_default();
                if rank(level) > allowed.get(name).map_or(0, |allowed| rank(allowed)) {
                    return (
                        422,
                        json!({ "message": format!("The permissions requested are not granted to this installation: {name}") }),
                    );
                }
                permissions.insert(name.clone(), level.to_owned());
            }
            let repositories: Vec<String> = body["repositories"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            if let Some(unknown) = repositories
                .iter()
                .find(|repo| !["shop", "blog"].contains(&repo.as_str()))
            {
                return (
                    422,
                    json!({ "message": format!("There is at least one repository that does not exist or is not accessible to the parent installation: {unknown}") }),
                );
            }
            let mut granted = permissions.clone();
            if state.grant_extra {
                granted.insert("administration".to_owned(), "write".to_owned());
            }
            let token = format!("ghs_{}", random_hex(18));
            state.tokens.insert(
                token.clone(),
                GitHubToken {
                    permissions: granted.clone(),
                    repositories: repositories.clone(),
                    revoked: false,
                    lag: state.lag,
                },
            );
            (
                201,
                json!({
                    "token": token,
                    "expires_at": rfc3339(now_secs() + 3600),
                    "permissions": granted,
                    "repository_selection": "selected",
                    "repositories": repositories.iter().map(|name| json!({ "name": name })).collect::<Vec<_>>(),
                }),
            )
        }
        ("GET", p) if p == format!("/app/installations/{INSTALLATION}") => {
            if state.hide_installation {
                return (404, json!({ "message": "Not Found" }));
            }
            if request
                .bearer()
                .ok_or("no bearer".to_owned())
                .and_then(|jwt| verify_jwt(jwt, public))
                .is_err()
            {
                state.bad_jwts += 1;
                return (
                    401,
                    json!({ "message": "A JSON web token could not be decoded" }),
                );
            }
            (
                200,
                json!({ "id": INSTALLATION, "account": { "login": "acme" }, "permissions": installation_permissions() }),
            )
        }
        ("DELETE", "/installation/token") => {
            let ignore = state.ignore_revoke;
            match request
                .bearer()
                .and_then(|token| state.tokens.get_mut(token))
            {
                Some(token) if !token.revoked => {
                    if !ignore {
                        token.revoked = true;
                    }
                    (204, Value::Null)
                }
                _ => bad_credentials(),
            }
        }
        ("GET", "/installation/repositories") => {
            if let Some(status) = state.probe_status {
                return (status, json!({ "message": "Server Error" }));
            }
            match request
                .bearer()
                .and_then(|token| state.tokens.get_mut(token))
            {
                Some(token) if !token.revoked || token.lag > 0 => {
                    if token.revoked {
                        token.lag -= 1;
                    }
                    (
                        200,
                        json!({ "total_count": token.repositories.len(), "repositories": [] }),
                    )
                }
                _ => bad_credentials(),
            }
        }
        _ => (404, json!({ "message": "Not Found" })),
    }
}

// ----- OpenBao --------------------------------------------------------------------------------

pub const BROKER_TOKEN: &str = "s.broker-test-token";

#[derive(Debug, Clone)]
pub struct BaoToken {
    pub token: String,
    pub policies: Vec<String>,
    pub revoked: bool,
    pub lag: usize,
}

#[derive(Debug, Default)]
pub struct BaoState {
    pub tokens: BTreeMap<String, BaoToken>,
    pub lag: usize,
    /// Refuse lookups (a broker token without `lookup-accessor`).
    pub blind_lookup: bool,
    /// The namespace its tokens are in: a request for another one knows none of them.
    pub namespace: Option<String>,
    /// The lease to state for new tokens, whatever was asked for.
    pub lease: Option<u64>,
    /// Answer every request with this, as something in front of OpenBao could.
    pub intercepted: Option<(u16, Value)>,
    /// Answer every lookup by accessor with this.
    pub probe_answer: Option<(u16, Value)>,
    /// Answer this many revocations with `503`.
    pub fail_revokes: usize,
}

pub struct MockBao {
    pub server: Server,
    pub state: Arc<Mutex<BaoState>>,
    /// What happens while OpenBao mints the next token.
    pub at_mint: Arc<Mutex<Option<Once>>>,
}

impl MockBao {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(BaoState::default()));
        let shared = state.clone();
        let at_mint: Arc<Mutex<Option<Once>>> = Arc::default();
        let minting = at_mint.clone();
        let handler: Arc<Handler> = Arc::new(move |request: &Request| {
            if request.path.contains("/token/create/") {
                let happens = minting.lock().unwrap().take();
                if let Some(happens) = happens {
                    happens();
                }
            }
            let mut state = shared.lock().unwrap();
            if request.path.ends_with("/revoke-accessor") && state.fail_revokes > 0 {
                state.fail_revokes -= 1;
                return (503, json!({ "errors": ["unavailable"] }));
            }
            bao(&mut state, request)
        });
        Self {
            server: Server::start(handler),
            state,
            at_mint,
        }
    }

    pub fn live_tokens(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .tokens
            .values()
            .filter(|token| !token.revoked)
            .count()
    }
}

fn invalid_accessor() -> (u16, Value) {
    (
        400,
        json!({ "errors": ["1 error occurred:\n\t* invalid accessor\n\n"] }),
    )
}

fn bao(state: &mut BaoState, request: &Request) -> (u16, Value) {
    if let Some(answer) = &state.intercepted {
        return answer.clone();
    }
    if request.headers.get("x-vault-token").map(String::as_str) != Some(BROKER_TOKEN) {
        return (403, json!({ "errors": ["permission denied"] }));
    }
    if let Some(answer) = &state.probe_answer
        && request.path.ends_with("/lookup-accessor")
    {
        return answer.clone();
    }
    let body = request.json();
    if request.path.ends_with("-accessor")
        && request.headers.get("x-vault-namespace") != state.namespace.as_ref()
    {
        return invalid_accessor();
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/v1/auth/token/lookup-self") => (
            200,
            json!({ "data": { "policies": ["default", "sanitaire-broker"], "ttl": 86_400, "renewable": true } }),
        ),
        ("POST", "/v1/auth/token/create") => (
            400,
            json!({ "errors": ["child policies must be subset of parent"] }),
        ),
        ("POST", "/v1/auth/token/create/sanitaire") => {
            let policies: Vec<String> = body["policies"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            if policies.iter().any(|policy| policy != "reports-read") {
                return (
                    400,
                    json!({ "errors": ["token policies must be subset of the role's allowed policies"] }),
                );
            }
            let ttl: u64 = body["ttl"]
                .as_str()
                .and_then(|ttl| ttl.trim_end_matches('s').parse().ok())
                .unwrap_or(2_764_800);
            let (token, accessor) = (format!("s.{}", random_hex(12)), random_hex(12));
            state.tokens.insert(
                accessor.clone(),
                BaoToken {
                    token: token.clone(),
                    policies: policies.clone(),
                    revoked: false,
                    lag: state.lag,
                },
            );
            let mut all = vec!["default".to_owned()];
            all.extend(policies);
            (
                200,
                json!({ "auth": {
                    "client_token": token, "accessor": accessor, "policies": all,
                    "token_policies": all, "lease_duration": state.lease.unwrap_or(ttl), "renewable": true, "orphan": false,
                }}),
            )
        }
        ("POST", "/v1/auth/token/revoke-accessor") => {
            match body["accessor"]
                .as_str()
                .and_then(|accessor| state.tokens.get_mut(accessor))
            {
                Some(token) if !token.revoked => {
                    token.revoked = true;
                    (204, Value::Null)
                }
                _ => invalid_accessor(),
            }
        }
        ("POST", "/v1/auth/token/lookup-accessor") => {
            if state.blind_lookup {
                return (
                    403,
                    json!({ "errors": ["1 error occurred:\n\t* permission denied\n\n"] }),
                );
            }
            match body["accessor"]
                .as_str()
                .and_then(|accessor| state.tokens.get_mut(accessor))
            {
                Some(token) if !token.revoked || token.lag > 0 => {
                    if token.revoked {
                        token.lag -= 1;
                    }
                    (
                        200,
                        json!({ "data": { "id": "", "policies": token.policies } }),
                    )
                }
                _ => invalid_accessor(),
            }
        }
        _ => (404, json!({ "errors": [] })),
    }
}

// ----- A guard session to issue credentials to --------------------------------------------------

/// The throwaway App key, read relative to this file so other crates' tests can share it.
pub const TEST_KEY: &[u8] = include_bytes!("../fixtures/github-app-test-key.pem");

/// A home directory with a guard state, a broker configuration pointing at the mocks, and
/// helpers to send hook calls.
pub struct Fixture {
    pub root: tempfile::TempDir,
    pub env: Env,
    pub github: MockGitHub,
    pub bao: MockBao,
    pub home: String,
    pub project: String,
}

fn private_file(path: &Path, contents: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

impl Fixture {
    pub fn new() -> Self {
        Self::with_extra("")
    }

    /// With extra configuration appended to `broker.toml`.
    pub fn with_extra(extra: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let state = home.join(".sanitaire");
        let project = home.join("code/shop");
        std::fs::create_dir_all(&project).unwrap();
        let github = MockGitHub::start();
        let bao = MockBao::start();
        private_file(&state.join("broker/openbao.token"), BROKER_TOKEN.as_bytes());
        private_file(&state.join("broker/github-app.pem"), TEST_KEY);
        let config = format!(
            r#"
[backends.bao]
kind = "openbao"
address = "{bao}"
token_file = "~/.sanitaire/broker/openbao.token"

[backends.github]
kind = "github-app"
app_id = "{APP_ID}"
installation_id = {INSTALLATION}
private_key_file = "~/.sanitaire/broker/github-app.pem"
api = "{github}"

[backends.dev]
kind = "env"

[credentials.shop-push]
backend = "github"
repositories = ["shop"]
permissions = {{ contents = "write", pull_requests = "write" }}

[credentials.shop-read]
backend = "github"
repositories = ["shop"]
permissions = {{ contents = "read" }}

[credentials.shop-admin]
backend = "github"
repositories = ["shop"]
permissions = {{ contents = "admin" }}

[credentials.reports]
backend = "bao"
policies = ["reports-read"]
ttl = "15m"

[credentials.manifest]
backend = "dev"
variable = "CARGO_MANIFEST_DIR"

[revocation]
budget = "3s"
{extra}
"#,
            bao = bao.server.url,
            github = github.server.url,
        );
        std::fs::write(state.join("broker.toml"), config).unwrap();
        let home = home.to_string_lossy().into_owned();
        let project = project.to_string_lossy().into_owned();
        let env = Env {
            state,
            home: Some(home.clone()),
            project: Some(project.clone()),
            now_ms: sanitaire_guard::engine::now_ms(),
        };
        Self {
            root,
            env,
            github,
            bao,
            home,
            project,
        }
    }

    /// Sends a hook call for `session`, letting the broker revoke afterwards.
    pub fn hook(&self, session: &str, event: &str, fields: &Value) -> Rendered {
        self.hook_with(session, event, fields, &BrokerRevoker)
    }

    /// Sends a hook call with a given revoker.
    pub fn hook_with(
        &self,
        session: &str,
        event: &str,
        fields: &Value,
        revoker: &dyn Revoker,
    ) -> Rendered {
        let mut payload = json!({
            "session_id": session,
            "hook_event_name": event,
            "cwd": self.project,
            "transcript_path": format!("{}/.claude/projects/{session}.jsonl", self.home),
            "permission_mode": "default",
        });
        if let (Some(payload), Some(fields)) = (payload.as_object_mut(), fields.as_object()) {
            payload.extend(fields.clone());
        }
        let mut env = self.env.clone();
        env.now_ms = sanitaire_guard::engine::now_ms();
        run_hook_with(&payload.to_string(), &env, revoker)
    }

    pub fn start(&self, session: &str) {
        let rendered = self.hook(session, "SessionStart", &json!({ "source": "startup" }));
        assert_eq!(rendered.exit_code, 0, "{rendered:?}");
    }

    /// The session reads a web page: it becomes exposed.
    pub fn read_web(&self, session: &str) -> Rendered {
        self.read_web_with(session, &BrokerRevoker)
    }

    /// The session reads a web page, with a given revoker.
    pub fn read_web_with(&self, session: &str, revoker: &dyn Revoker) -> Rendered {
        let fields = json!({
            "tool_name": "WebFetch",
            "tool_input": { "url": "https://forum.example.net/t/1", "prompt": "summarize" },
            "tool_use_id": format!("t-{}", random_hex(4)),
        });
        let pre = self.hook_with(session, "PreToolUse", &fields, revoker);
        assert_eq!(pre.exit_code, 0, "{pre:?}");
        let mut post = fields;
        post["tool_response"] = json!({ "result": "ok" });
        self.hook_with(session, "PostToolUse", &post, revoker)
    }

    /// The session reads a file through the Read tool.
    pub fn read_file(&self, session: &str, path: &str) -> Rendered {
        let fields = json!({
            "tool_name": "Read",
            "tool_input": { "file_path": path },
            "tool_use_id": format!("t-{}", random_hex(4)),
        });
        let pre = self.hook(session, "PreToolUse", &fields);
        let mut post = fields;
        post["tool_response"] = json!({ "content": "" });
        let _ = self.hook(session, "PostToolUse", &post);
        pre
    }

    pub fn checkpoint_key(&self, session: &str) -> String {
        sanitaire_guard::ops::seal_log(&self.env, session)
            .unwrap()
            .checkpoint_key
    }
}

//! Relaying MCP's stdio transport (newline-delimited JSON-RPC) between the client, Claude Code,
//! and the server the launcher starts, under a [`Policy`] that can refuse a call or restart the
//! server first.
//!
//! The gate fails closed: every client message except the session's plumbing ([`PLUMBING`]) goes
//! through the policy, whatever its method (`resources/read` can use a credential as surely as
//! `tools/call`), and lines that are not one JSON-RPC message (batches, which MCP no longer has,
//! and anything unparseable) are refused rather than relayed.
//!
//! One event loop owns all state; reader threads only turn lines into events. A restart drains the
//! calls in flight, stops the old server, starts a new one, and replays the client's `initialize`
//! and `notifications/initialized` to it, swallowing the reply, so the client keeps talking to one
//! server; the policy hears if the new server describes itself differently. Client messages that
//! arrive meanwhile wait and keep their order, except what belongs to the old server: answers to
//! its questions, and cancellations of what it was asked, go to it for as long as it runs.
//!
//! Servers number their questions (sampling, elicitation, roots) from 0, so after a restart the ids
//! repeat. The client therefore sees ids of the relay's own, and an answer to a question that the
//! current server did not ask is dropped. Every [`TICK`], by the clock rather than when
//! traffic pauses, the policy is told, so it can act without a request: a chatty server, a client
//! that only pings, or a long wait cannot starve it.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{self, BufRead, BufReader, Read, Write},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json, value::RawValue};

/// How long a restart waits for calls in flight to finish.
const DRAIN: Duration = Duration::from_secs(5);

/// How long a restarted server may take to answer the replayed `initialize`.
const HANDSHAKE: Duration = Duration::from_secs(20);

/// How long a server may take to exit once its input is closed.
const GRACE: Duration = Duration::from_secs(3);

/// How long to wait before starting a server again that did not start the first time: what it needs,
/// such as a port, may not be free yet.
const AGAIN: Duration = Duration::from_secs(1);

/// How often the policy is told the time, however busy the relay is.
pub const TICK: Duration = Duration::from_secs(2);

/// Client messages that are the session's own plumbing and never reach a credential: the
/// handshake, liveness, cancellation, roots changing, and listing the tools.
pub const PLUMBING: &[&str] = &[
    "initialize",
    "notifications/initialized",
    "ping",
    CANCELLED,
    "notifications/roots/list_changed",
    "tools/list",
];

/// A started server.
pub struct Started {
    /// Its standard input.
    pub stdin: Box<dyn Write + Send>,
    /// Its standard output.
    pub stdout: Box<dyn Read + Send>,
    /// Its standard error, copied to the launcher's.
    pub stderr: Option<Box<dyn Read + Send>>,
    /// What stops it.
    pub handle: Box<dyn Handle>,
}

/// Stops a server.
pub trait Handle: Send {
    /// Whether it has ended.
    fn ended(&mut self) -> bool;

    /// Waits up to `grace` for the server to exit (its input already closed), then kills it.
    /// Returns its exit code, if it has one.
    fn stop(&mut self, grace: Duration) -> Option<i32>;
}

/// Starts servers.
pub trait Spawner {
    /// Starts the server with exactly `env` as its environment.
    ///
    /// # Errors
    /// Fails if the server cannot be started.
    fn spawn(&mut self, env: &[(String, String)]) -> io::Result<Started>;
}

/// What a call that a restart cut off is told. It may have had its effect already.
const CUT_OFF: &str = "sanitaire restarted the server to change its credentials before it answered. The request may or may not have completed: check before repeating it";

/// What a call is told whose server ended before it answered. It may have had its effect already.
const ENDED: &str = "the server ended before it answered. The request may or may not have completed: check before repeating it";

/// What a call is told that no server saw, because the relay ends.
const UNSEEN: &str = "the server has ended, and never saw this request: reconnect it (/mcp)";

/// What either side sends to take back a request.
const CANCELLED: &str = "notifications/cancelled";

/// How many events to take in at once, so that a server that never stops talking holds up no call.
const CATCH_UP: usize = 1000;

/// How many verdicts one message may take: a wait, a restart, and what comes of them.
const VERDICTS: usize = 6;

/// What to do with a `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Relay it.
    Forward,
    /// Answer it with an error result carrying this text, and do not relay it.
    Refuse(String),
    /// Hold it until no call is in flight, or this long, then ask again.
    Wait(Duration),
    /// Restart the server with this environment, then ask again.
    Restart(Vec<(String, String)>),
}

/// Decides what the server starts with and which messages reach it.
pub trait Policy {
    /// The first server's environment, decided when the client's first message arrives. The
    /// client waits meanwhile.
    fn first_environment(&mut self) -> Vec<(String, String)>;
    /// What to do with a client request or notification that is not [`PLUMBING`]. `busy` is
    /// whether the server still owes the client an answer.
    fn check(&mut self, message: &Value, busy: bool) -> Verdict;
    /// The server was restarted as [`Verdict::Restart`] asked, and the message that led to it dealt
    /// with. `changed` says how the new server describes itself differently from the first.
    fn restarted(&mut self, _changed: Option<&str>) {}
    /// Another [`TICK`] has passed.
    fn tick(&mut self) {}
    /// The client or the server has gone, or relaying failed.
    fn finish(&mut self) {}
}

enum Event {
    Client(String),
    ClientClosed,
    ServerLine(u64, String),
    ServerClosed(u64),
}

struct Server {
    stdin: Box<dyn Write + Send>,
    handle: Box<dyn Handle>,
}

/// Why relaying ended.
enum End {
    ClientGone,
    ServerExited,
}

struct Relay<'a> {
    events: Receiver<Event>,
    sender: Sender<Event>,
    out: &'a mut dyn Write,
    server: Option<Server>,
    generation: u64,
    /// Whether the current server's output has ended, so that it answers nothing more.
    silent: bool,
    in_flight: HashSet<String>,
    /// The current server's questions the client has not answered: the server's own id of each, by
    /// the id the client knows it by.
    questions: HashMap<String, Value>,
    /// How many questions any server asked.
    asked: u64,
    initialize: Option<Value>,
    initialized: bool,
    waiting: VecDeque<Event>,
    /// The request the policy is being asked about.
    judging: Option<String>,
    /// Whether the client has cancelled it since.
    taken_back: bool,
    last_tick: Instant,
    client_gone: bool,
    /// How the first server described itself.
    described: Option<Value>,
    /// The client's first `initialize`, whose answer describes the server.
    describing: Option<String>,
    /// Set by a restart until the policy has heard of it.
    restarted: Option<Option<String>>,
}

/// What of an answer to `initialize` a client goes by for as long as it is connected. What [`Value`]
/// does not take, such as half an emoji, is compared by its text. An error describes nothing.
fn description(answer: &str) -> Option<Value> {
    let about = serde_json::from_str::<Handshake>(answer).ok()?.result?;
    let server = about
        .server
        .and_then(|server| serde_json::from_str::<ServerInfo>(server.get()).ok())
        .unwrap_or_default();
    Some(json!({
        "name": part(server.name.as_deref()),
        "version": part(server.version.as_deref()),
        "capabilities": part(about.capabilities.as_deref()),
    }))
}

fn part(raw: Option<&RawValue>) -> Value {
    raw.map_or(Value::Null, |raw| {
        serde_json::from_str(raw.get()).unwrap_or_else(|_| raw.get().into())
    })
}

#[derive(Deserialize)]
struct Handshake {
    /// None in an error.
    result: Option<Described>,
}

#[derive(Deserialize)]
struct Described {
    #[serde(rename = "serverInfo")]
    server: Option<Box<RawValue>>,
    capabilities: Option<Box<RawValue>>,
}

#[derive(Default, Deserialize)]
struct ServerInfo {
    name: Option<Box<RawValue>>,
    version: Option<Box<RawValue>>,
}

/// How `new` differs from `old`, both from [`description`].
fn difference(old: &Value, new: &Value) -> Option<String> {
    let changes: Vec<String> = ["name", "version", "capabilities"]
        .into_iter()
        .filter(|field| old[*field] != new[*field])
        .map(|field| format!("its {field} was {} and is now {}", old[field], new[field]))
        .collect();
    (!changes.is_empty()).then(|| changes.join("; "))
}

/// A JSON-RPC id as a key: its JSON text, so `1` and `"1"` stay apart.
fn key(id: &Value) -> String {
    id.to_string()
}

fn is_response(message: &Value) -> bool {
    message.get("method").is_none()
        && message.get("id").is_some()
        && (message.get("result").is_some() || message.get("error").is_some())
}

/// What says which request a message answers. Read alone where the whole cannot be: servers write
/// halves of surrogate pairs and deep nesting, and [`Value`] takes neither.
#[derive(Deserialize)]
struct Envelope {
    id: Option<Value>,
    method: Option<IgnoredAny>,
}

/// Relays between `client_in`/`client_out` and servers `spawner` starts, until the client goes
/// away or the server exits. Returns the exit code to leave with.
///
/// # Errors
/// Fails if the client cannot be written to, or a server cannot be started or restarted.
pub fn relay(
    client_in: Box<dyn Read + Send>,
    client_out: &mut dyn Write,
    spawner: &mut dyn Spawner,
    policy: &mut dyn Policy,
) -> io::Result<i32> {
    let (sender, events) = mpsc::channel();
    let client_sender = sender.clone();
    thread::spawn(move || {
        for line in BufReader::new(client_in).lines() {
            match line {
                Ok(line) if line.trim().is_empty() => {}
                Ok(line) => {
                    if client_sender.send(Event::Client(line)).is_err() {
                        return;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = client_sender.send(Event::ClientClosed);
    });
    let mut relay = Relay {
        events,
        sender,
        out: client_out,
        server: None,
        generation: 0,
        silent: false,
        in_flight: HashSet::new(),
        questions: HashMap::new(),
        asked: 0,
        initialize: None,
        initialized: false,
        waiting: VecDeque::new(),
        judging: None,
        taken_back: false,
        last_tick: Instant::now(),
        client_gone: false,
        described: None,
        describing: None,
        restarted: None,
    };
    let end = relay.run(spawner, policy);
    // However it ended, what the server held need not outlive it.
    policy.finish();
    match end {
        Ok(End::ServerExited) => {
            relay.answer_the_rest();
            Ok(relay.server_exited())
        }
        Ok(End::ClientGone) => Ok(relay.shutdown()),
        Err(error) => {
            relay.answer_the_rest();
            relay.shutdown();
            Err(error)
        }
    }
}

impl Relay<'_> {
    fn run(&mut self, spawner: &mut dyn Spawner, policy: &mut dyn Policy) -> io::Result<End> {
        loop {
            self.tick(policy);
            let event = match self.waiting.pop_front() {
                Some(event) => event,
                None => match self
                    .events
                    .recv_timeout(TICK.saturating_sub(self.last_tick.elapsed()))
                {
                    Ok(event) => event,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => return Ok(End::ClientGone),
                },
            };
            match event {
                Event::Client(line) => {
                    let handled = self.client(&line, spawner, policy);
                    if let Some(changed) = self.restarted.take() {
                        policy.restarted(changed.as_deref());
                    }
                    handled?;
                }
                Event::ClientClosed => return Ok(End::ClientGone),
                Event::ServerLine(generation, line) if generation == self.generation => {
                    self.server_line(&line)?;
                }
                Event::ServerClosed(generation) if generation == self.generation => {
                    return Ok(End::ServerExited);
                }
                // Events from a server that was replaced.
                Event::ServerLine(..) | Event::ServerClosed(_) => {}
            }
        }
    }

    fn tick(&mut self, policy: &mut dyn Policy) {
        if self.last_tick.elapsed() >= TICK {
            policy.tick();
            self.last_tick = Instant::now();
        }
    }

    /// `left`, or less if the policy is to hear the time before that.
    fn until_tick(&self, left: Duration) -> Duration {
        left.min(TICK.saturating_sub(self.last_tick.elapsed()))
    }

    /// Relays the server's answers until no call is in flight, `limit` passes, or either side is
    /// gone, holding what the client sends meanwhile unless it belongs to this server.
    fn settle(&mut self, limit: Duration, policy: &mut dyn Policy) -> io::Result<()> {
        let deadline = Instant::now() + limit;
        while !self.in_flight.is_empty() && !self.client_gone {
            self.tick(policy);
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match self.events.recv_timeout(self.until_tick(left)) {
                Ok(Event::ServerLine(generation, line)) if generation == self.generation => {
                    self.server_line(&line)?;
                }
                Ok(event @ Event::ServerClosed(generation)) if generation == self.generation => {
                    self.server_closed(event)?;
                }
                Ok(Event::ClientClosed) => self.hold_back(Event::ClientClosed),
                Ok(Event::Client(line)) => self.hear(line),
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        Ok(())
    }

    /// Takes in what arrived while the policy was asked, which can take seconds: the client may have
    /// cancelled the very request.
    fn catch_up(&mut self) -> io::Result<()> {
        for _ in 0..CATCH_UP {
            match self.events.try_recv() {
                Ok(Event::ServerLine(generation, line)) if generation == self.generation => {
                    self.server_line(&line)?;
                }
                Ok(Event::Client(line)) => self.hear(line),
                // What the client sent before it left is still dealt with.
                Ok(event @ Event::ClientClosed) => self.waiting.push_back(event),
                Ok(event @ Event::ServerClosed(generation)) if generation == self.generation => {
                    self.server_closed(event)?;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        Ok(())
    }

    /// Notes that the server ended by itself while a request is held back: nothing it was asked will
    /// be answered, so nothing waits for that.
    fn server_closed(&mut self, event: Event) -> io::Result<()> {
        self.silent = true;
        self.waiting.push_back(event);
        self.abandon(ENDED)
    }

    /// Answers every request in flight with an error.
    fn abandon(&mut self, why: &str) -> io::Result<()> {
        let abandoned: Vec<String> = self.in_flight.drain().collect();
        for id in abandoned {
            let id = serde_json::from_str(&id).unwrap_or(Value::Null);
            self.write_error(&id, -32603, why)?;
        }
        Ok(())
    }

    /// Answers what the client still waits for when the relay ends, so that no request is left
    /// without a word. The client may have gone as well.
    fn answer_the_rest(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::ServerLine(generation, line) if generation == self.generation => {
                    let _ = self.server_line(&line);
                }
                Event::Client(line) => self.hear(line),
                _ => {}
            }
        }
        let _ = self.abandon(ENDED);
        for event in std::mem::take(&mut self.waiting) {
            let Event::Client(line) = event else { continue };
            let message: Value = serde_json::from_str(&line).unwrap_or_default();
            if message.get("method").is_some()
                && let Some(id) = message.get("id")
            {
                let _ = self.write_error(id, -32603, UNSEEN);
            }
        }
    }

    /// Passes on what belongs to the current server and holds back the rest.
    fn hear(&mut self, line: String) {
        let message = serde_json::from_str(&line).unwrap_or_default();
        if !self.reply(&message) && !self.cancel(&line, &message) {
            self.hold_back(Event::Client(line));
        }
    }

    fn write_client(&mut self, line: &str) -> io::Result<()> {
        self.out.write_all(line.as_bytes())?;
        self.out.write_all(b"\n")?;
        self.out.flush()
    }

    fn write_server(&mut self, line: &str) {
        if let Some(server) = self.server.as_mut() {
            // A server that stopped reading reports itself through its closed output.
            let _ = server
                .stdin
                .write_all(line.as_bytes())
                .and_then(|()| server.stdin.write_all(b"\n"))
                .and_then(|()| server.stdin.flush());
        }
    }

    /// Passes on the client's answer to a question of the current server, and drops one to any other
    /// question. Returns whether `message` is an answer.
    fn reply(&mut self, message: &Value) -> bool {
        if !is_response(message) {
            return false;
        }
        if let Some(id) = self.questions.remove(&key(&message["id"])) {
            let mut answer = message.clone();
            answer["id"] = id;
            self.write_server(&answer.to_string());
        }
        true
    }

    /// Passes on the client's cancellation of a request the current server has not answered. No
    /// answer to it is due any more. Returns whether `message` is one.
    fn cancel(&mut self, line: &str, message: &Value) -> bool {
        let cancels = message["method"] == CANCELLED
            && self.in_flight.remove(&key(&message["params"]["requestId"]));
        if cancels {
            self.write_server(line);
        }
        cancels
    }

    fn start(&mut self, spawner: &mut dyn Spawner, env: &[(String, String)]) -> io::Result<()> {
        let started = spawner.spawn(env)?;
        self.generation += 1;
        self.silent = false;
        let generation = self.generation;
        let sender = self.sender.clone();
        let stdout = started.stdout;
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(line) if line.trim().is_empty() => {}
                    Ok(line) => {
                        if sender.send(Event::ServerLine(generation, line)).is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = sender.send(Event::ServerClosed(generation));
        });
        if let Some(stderr) = started.stderr {
            thread::spawn(move || {
                let mut stderr = BufReader::new(stderr);
                let mut line = Vec::new();
                while stderr
                    .read_until(b'\n', &mut line)
                    .is_ok_and(|read| read > 0)
                {
                    let _ = io::stderr().write_all(&line);
                    line.clear();
                }
            });
        }
        self.server = Some(Server {
            stdin: started.stdin,
            handle: started.handle,
        });
        Ok(())
    }

    fn client(
        &mut self,
        line: &str,
        spawner: &mut dyn Spawner,
        policy: &mut dyn Policy,
    ) -> io::Result<()> {
        // One JSON-RPC message per line, or nothing reaches the server.
        let message = match serde_json::from_str::<Value>(line) {
            Ok(message @ Value::Object(_)) => message,
            Ok(Value::Array(_)) => {
                return self.reject(
                    -32600,
                    "sanitaire: JSON-RPC batches are not part of MCP; send one message per line",
                );
            }
            _ => {
                // The client waits for the answer to a request, and knows it by its id.
                let id = match serde_json::from_str(line) {
                    Ok(Envelope {
                        id: Some(id),
                        method: Some(_),
                    }) => id,
                    _ => Value::Null,
                };
                return self.write_error(
                    &id,
                    -32700,
                    "sanitaire: a line that cannot be read as a JSON-RPC message",
                );
            }
        };
        let method = message.get("method").and_then(Value::as_str);
        let id = message.get("id");
        if self.server.is_none() {
            let env = policy.first_environment();
            self.start(spawner, &env)?;
        }
        match method {
            // A response to a request the server made (sampling, elicitation, roots).
            None if self.reply(&message) => return Ok(()),
            None => {
                return self.reject(
                    -32600,
                    "sanitaire: not a JSON-RPC request, notification or response",
                );
            }
            Some("initialize") => {
                if self.described.is_none() {
                    self.describing = id.map(key);
                }
                self.initialize = Some(message.clone());
            }
            Some("notifications/initialized") => self.initialized = true,
            Some(CANCELLED) => {
                // One of a request that was answered, refused or cut off concerns no server.
                self.cancel(line, &message);
                return Ok(());
            }
            Some(plumbing) if PLUMBING.contains(&plumbing) => {}
            Some(method) => {
                self.judging = id.map(key);
                self.taken_back = false;
                let judged = self.judge(&message, spawner, policy);
                self.judging = None;
                if let (Err(error), Some(id)) = (&judged, id) {
                    self.write_error(id, -32603, &format!("sanitaire: {error}"))?;
                }
                let refused = judged?;
                if self.taken_back {
                    // No server has seen it, and the client waits for no answer.
                    return Ok(());
                }
                if let Some(text) = refused {
                    let Some(id) = id else {
                        // A notification cannot be answered; it just does not arrive.
                        return Ok(());
                    };
                    let refusal = if method == "tools/call" {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": text }],
                                "isError": true,
                            },
                        })
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32001, "message": text },
                        })
                    };
                    return self.write_client(&refusal.to_string());
                }
            }
        }
        if method.is_some()
            && let Some(id) = id
        {
            self.in_flight.insert(key(id));
        }
        self.write_server(line);
        Ok(())
    }

    /// Does what the policy asks before `message` may pass; returns why it may not. A wait or a
    /// restart takes time in which the session can change, so the policy is asked again after it.
    fn judge(
        &mut self,
        message: &Value,
        spawner: &mut dyn Spawner,
        policy: &mut dyn Policy,
    ) -> io::Result<Option<String>> {
        for _ in 0..VERDICTS {
            if self.client_gone {
                return Ok(Some("sanitaire: the client has gone".to_owned()));
            }
            if self.taken_back {
                return Ok(None);
            }
            let verdict = policy.check(message, !self.in_flight.is_empty());
            self.catch_up()?;
            match verdict {
                Verdict::Forward => return Ok(None),
                Verdict::Refuse(text) => return Ok(Some(text)),
                Verdict::Wait(limit) => {
                    self.client_gone |= self.client_left();
                    self.settle(limit, policy)?;
                }
                Verdict::Restart(env) => {
                    self.client_gone |= self.client_left();
                    self.restart(spawner, &env, policy)?;
                }
            }
        }
        Ok(Some(
            "sanitaire: the server's credentials keep changing; try again".to_owned(),
        ))
    }

    /// Answers a line that cannot be relayed with a JSON-RPC error that has no id.
    fn reject(&mut self, code: i64, message: &str) -> io::Result<()> {
        self.write_error(&Value::Null, code, message)
    }

    fn write_error(&mut self, id: &Value, code: i64, message: &str) -> io::Result<()> {
        let error = json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message },
        });
        self.write_client(&error.to_string())
    }

    fn server_line(&mut self, line: &str) -> io::Result<()> {
        let Ok(mut message) = serde_json::from_str::<Value>(line) else {
            if let Ok(Envelope {
                id: Some(id),
                method,
            }) = serde_json::from_str(line)
            {
                if method.is_some() {
                    // A question. It cannot be given an id of the relay's own, so the client's
                    // answer would not find its way back.
                    let error = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32700,
                            "message": "sanitaire: a request that cannot be read",
                        },
                    });
                    self.write_server(&error.to_string());
                    return Ok(());
                }
                self.answered(&id, line);
            }
            return self.write_client(line);
        };
        if message["method"] == CANCELLED {
            // The server takes a question back: name it as the client knows it.
            let Some(taken_back) = message
                .get_mut("params")
                .and_then(|params| params.get_mut("requestId"))
            else {
                return Ok(());
            };
            let known = self.questions.iter().find(|(_, id)| *id == taken_back);
            let Some((known, _)) = known else {
                return Ok(());
            };
            *taken_back = serde_json::from_str(known)?;
            return self.write_client(&message.to_string());
        }
        if message.get("method").is_some()
            && let Some(id) = message.get("id").cloned()
        {
            if !(id.is_string() || id.is_number()) {
                // MCP allows no other id, so no answer could be matched to it.
                return Ok(());
            }
            self.asked += 1;
            let known = json!(format!("sanitaire-{}", self.asked));
            self.questions.insert(key(&known), id);
            message["id"] = known;
            return self.write_client(&message.to_string());
        }
        if is_response(&message)
            && let Some(id) = message.get("id")
        {
            self.answered(id, line);
        }
        self.write_client(line)
    }

    /// Notes that the server answered the client's request `id` with `line`.
    fn answered(&mut self, id: &Value, line: &str) {
        let id = key(id);
        if self.describing.as_ref() == Some(&id) {
            self.describing = None;
            self.described = description(line);
        }
        self.in_flight.remove(&id);
    }

    /// Replaces the server with one started with `env`, replaying the client's handshake.
    fn restart(
        &mut self,
        spawner: &mut dyn Spawner,
        env: &[(String, String)],
        policy: &mut dyn Policy,
    ) -> io::Result<()> {
        // Let the old server finish what it was asked.
        self.settle(DRAIN, policy)?;
        if let Some(server) = self.server.as_mut() {
            // It ends on its own if it can, and lets go of its ports and lock files. What it wrote
            // until then may still be on its way when it has.
            server.stdin = Box::new(io::sink());
            let deadline = Instant::now() + GRACE;
            while Instant::now() < deadline
                && !self.client_gone
                && self
                    .server
                    .as_mut()
                    .is_some_and(|server| !(self.silent && server.handle.ended()))
            {
                self.pause(Duration::from_millis(20), policy)?;
            }
        }
        if self.client_gone {
            // Nobody needs a new server. The credentials go first, then this one, as at any leaving.
            return Ok(());
        }
        self.stop_now();
        self.abandon(CUT_OFF)?;
        if let Err(first) = self.replace(spawner, env, policy) {
            self.stop_now();
            self.pause(AGAIN, policy)?;
            if self.client_gone {
                return Err(first);
            }
            if let Err(error) = self.replace(spawner, env, policy) {
                self.stop_now();
                return Err(io::Error::other(format!(
                    "the server was stopped to change its credentials, and did not start again, tried twice ({first}; then {error}): reconnect it (/mcp)"
                )));
            }
        }
        Ok(())
    }

    /// Lets time pass during a restart: the policy goes on hearing it, so that a session exposed
    /// meanwhile loses its credentials, and what the client sends waits. Ends early if it leaves.
    fn pause(&mut self, span: Duration, policy: &mut dyn Policy) -> io::Result<()> {
        let deadline = Instant::now() + span;
        while !self.client_gone {
            self.tick(policy);
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match self.events.recv_timeout(self.until_tick(left)) {
                Ok(Event::ServerLine(generation, line))
                    if generation == self.generation && self.server.is_some() =>
                {
                    self.server_line(&line)?;
                }
                Ok(event @ (Event::Client(_) | Event::ClientClosed)) => self.hold_back(event),
                Ok(Event::ServerClosed(generation)) if generation == self.generation => {
                    self.silent = true;
                }
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        Ok(())
    }

    fn hold_back(&mut self, event: Event) {
        self.client_gone |= matches!(event, Event::ClientClosed);
        if !self.take_back(&event) {
            self.waiting.push_back(event);
        }
    }

    /// Whether the client's leaving is among what waits.
    fn client_left(&self) -> bool {
        self.waiting
            .iter()
            .any(|event| matches!(event, Event::ClientClosed))
    }

    /// Drops a request held back that `event` cancels: no server has seen it. Returns whether it
    /// did.
    fn take_back(&mut self, event: &Event) -> bool {
        let Event::Client(line) = event else {
            return false;
        };
        let message: Value = serde_json::from_str(line).unwrap_or_default();
        if message["method"] != CANCELLED {
            return false;
        }
        let id = key(&message["params"]["requestId"]);
        if self.judging.as_ref() == Some(&id) {
            self.taken_back = true;
            return true;
        }
        let held = self.waiting.iter().position(|event| {
            let Event::Client(line) = event else {
                return false;
            };
            let request: Value = serde_json::from_str(line).unwrap_or_default();
            // MCP does not let a client cancel its `initialize`.
            request["method"]
                .as_str()
                .is_some_and(|method| method != "initialize")
                && request.get("id").is_some_and(|held| key(held) == id)
        });
        held.is_some_and(|index| self.waiting.remove(index).is_some())
    }

    fn stop_now(&mut self) {
        if let Some(mut server) = self.server.take() {
            drop(server.stdin);
            server.handle.stop(Duration::ZERO);
        }
    }

    /// Starts a server in the place of one that was stopped, and replays the client's handshake.
    fn replace(
        &mut self,
        spawner: &mut dyn Spawner,
        env: &[(String, String)],
        policy: &mut dyn Policy,
    ) -> io::Result<()> {
        // Nobody waits for the answers to the last one's questions any more.
        let questions: Vec<String> = self.questions.drain().map(|(known, _)| known).collect();
        for known in questions {
            let id: Value = serde_json::from_str(&known).unwrap_or(Value::Null);
            let cancelled = json!({
                "jsonrpc": "2.0",
                "method": CANCELLED,
                "params": { "requestId": id, "reason": "sanitaire restarted the server" },
            });
            self.write_client(&cancelled.to_string())?;
        }
        self.start(spawner, env)?;
        self.restarted = Some(None);
        if let Some(mut initialize) = self.initialize.clone() {
            let replay = json!(format!("sanitaire-handshake-{}", self.generation));
            initialize["id"] = replay.clone();
            self.write_server(&initialize.to_string());
            let deadline = Instant::now() + HANDSHAKE;
            loop {
                if self.client_gone {
                    return Err(io::Error::other("the client left during a restart"));
                }
                self.tick(policy);
                let left = deadline.saturating_duration_since(Instant::now());
                match self.events.recv_timeout(self.until_tick(left)) {
                    Ok(Event::ServerLine(generation, line)) if generation == self.generation => {
                        let answers = serde_json::from_str(&line).is_ok_and(|message: Envelope| {
                            message.method.is_none() && message.id.as_ref() == Some(&replay)
                        });
                        if answers {
                            if let Some(old) = &self.described {
                                let new = description(&line).unwrap_or_default();
                                self.restarted = Some(difference(old, &new));
                            }
                            break;
                        }
                        // Notifications and requests the new server sends while starting.
                        self.server_line(&line)?;
                    }
                    Ok(Event::ServerClosed(generation)) if generation == self.generation => {
                        return Err(io::Error::other(
                            "the restarted server exited during its handshake",
                        ));
                    }
                    Ok(event @ (Event::Client(_) | Event::ClientClosed)) => self.hold_back(event),
                    Ok(_) => {}
                    Err(RecvTimeoutError::Timeout) if !left.is_zero() => {}
                    Err(_) => {
                        return Err(io::Error::other(
                            "the restarted server did not answer its handshake",
                        ));
                    }
                }
            }
            if self.initialized {
                self.write_server(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
            }
        }
        Ok(())
    }

    fn shutdown(&mut self) -> i32 {
        match self.server.take() {
            Some(mut server) => {
                drop(server.stdin);
                server.handle.stop(GRACE);
                0
            }
            None => 0,
        }
    }

    fn server_exited(&mut self) -> i32 {
        match self.server.take() {
            Some(mut server) => {
                drop(server.stdin);
                server.handle.stop(GRACE).unwrap_or(1)
            }
            None => 1,
        }
    }
}

/// Starts real processes.
#[derive(Debug, Clone)]
pub struct CommandSpawner {
    program: std::ffi::OsString,
    args: Vec<std::ffi::OsString>,
}

impl CommandSpawner {
    /// A spawner for `command`, the program and its arguments.
    ///
    /// # Errors
    /// Fails if `command` is empty.
    pub fn new(command: &[std::ffi::OsString]) -> Result<Self, String> {
        let (program, args) = command
            .split_first()
            .ok_or_else(|| "name the server's command after --".to_owned())?;
        Ok(Self {
            program: program.clone(),
            args: args.to_vec(),
        })
    }
}

struct ChildHandle(std::process::Child);

impl Handle for ChildHandle {
    fn ended(&mut self) -> bool {
        !matches!(self.0.try_wait(), Ok(None))
    }

    fn stop(&mut self, grace: Duration) -> Option<i32> {
        let deadline = Instant::now() + grace;
        loop {
            match self.0.try_wait() {
                Ok(Some(status)) => return status.code(),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                _ => break,
            }
        }
        let _ = self.0.kill();
        self.0.wait().ok().and_then(|status| status.code())
    }
}

impl Spawner for CommandSpawner {
    fn spawn(&mut self, env: &[(String, String)]) -> io::Result<Started> {
        use std::process::{Command, Stdio};
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .env_clear()
            .envs(env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            return Err(io::Error::other("the server's pipes were not created"));
        };
        let stderr = child
            .stderr
            .take()
            .map(|stderr| Box::new(stderr) as Box<dyn Read + Send>);
        Ok(Started {
            stdin: Box::new(stdin),
            stdout: Box::new(stdout),
            stderr,
            handle: Box::new(ChildHandle(child)),
        })
    }
}

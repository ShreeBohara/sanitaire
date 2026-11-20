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
//! server. Client messages that arrive meanwhile wait and keep their order. Every [`TICK`], by the
//! clock rather than when traffic pauses, the policy is told, so it can act without a request: a
//! chatty server or a client that only pings cannot starve it.

use std::{
    collections::{HashSet, VecDeque},
    io::{self, BufRead, BufReader, Read, Write},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

/// How long a restart waits for calls in flight to finish.
const DRAIN: Duration = Duration::from_secs(5);

/// How long a restarted server may take to answer the replayed `initialize`.
const HANDSHAKE: Duration = Duration::from_secs(20);

/// How long a server may take to exit once its input is closed.
const GRACE: Duration = Duration::from_secs(3);

/// How often the policy is told the time, however busy the relay is.
pub const TICK: Duration = Duration::from_secs(2);

/// Client messages that are the session's own plumbing and never reach a credential: the
/// handshake, liveness, cancellation, roots changing, and listing the tools.
pub const PLUMBING: &[&str] = &[
    "initialize",
    "notifications/initialized",
    "ping",
    "notifications/cancelled",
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

/// What to do with a `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Relay it.
    Forward,
    /// Answer it with an error result carrying this text, and do not relay it.
    Refuse(String),
    /// Restart the server with this environment, then relay it.
    Restart(Vec<(String, String)>),
}

/// Decides what the server starts with and which messages reach it.
pub trait Policy {
    /// The first server's environment, decided when the client's first message arrives. The
    /// client waits meanwhile.
    fn first_environment(&mut self) -> Vec<(String, String)>;
    /// What to do with a client request or notification that is not [`PLUMBING`].
    fn check(&mut self, message: &Value) -> Verdict;
    /// Another [`TICK`] has passed.
    fn tick(&mut self) {}
    /// The client has gone; the server is about to be stopped.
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

struct Relay<'a> {
    events: Receiver<Event>,
    sender: Sender<Event>,
    out: &'a mut dyn Write,
    server: Option<Server>,
    generation: u64,
    in_flight: HashSet<String>,
    initialize: Option<Value>,
    initialized: bool,
    waiting: VecDeque<Event>,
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
        in_flight: HashSet::new(),
        initialize: None,
        initialized: false,
        waiting: VecDeque::new(),
    };
    let mut last_tick = Instant::now();
    loop {
        if last_tick.elapsed() >= TICK {
            policy.tick();
            last_tick = Instant::now();
        }
        let event = match relay.waiting.pop_front() {
            Some(event) => event,
            None => match relay
                .events
                .recv_timeout(TICK.saturating_sub(last_tick.elapsed()))
            {
                Ok(event) => event,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Ok(0),
            },
        };
        match event {
            Event::Client(line) => relay.client(&line, spawner, policy)?,
            Event::ClientClosed => {
                policy.finish();
                return Ok(relay.shutdown());
            }
            Event::ServerLine(generation, line) if generation == relay.generation => {
                relay.server_line(&line)?;
            }
            Event::ServerClosed(generation) if generation == relay.generation => {
                return Ok(relay.server_exited());
            }
            // Events from a server that was replaced.
            Event::ServerLine(..) | Event::ServerClosed(_) => {}
        }
    }
}

impl Relay<'_> {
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

    fn start(&mut self, spawner: &mut dyn Spawner, env: &[(String, String)]) -> io::Result<()> {
        let started = spawner.spawn(env)?;
        self.generation += 1;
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
            _ => return self.reject(-32700, "sanitaire: a line that is not a JSON-RPC message"),
        };
        let method = message.get("method").and_then(Value::as_str);
        let id = message.get("id");
        if self.server.is_none() {
            let env = policy.first_environment();
            self.start(spawner, &env)?;
        }
        match method {
            // A response to a request the server made (sampling, elicitation, roots).
            None if is_response(&message) => {}
            None => {
                return self.reject(
                    -32600,
                    "sanitaire: not a JSON-RPC request, notification or response",
                );
            }
            Some("initialize") => self.initialize = Some(message.clone()),
            Some("notifications/initialized") => self.initialized = true,
            Some(plumbing) if PLUMBING.contains(&plumbing) => {}
            Some(method) => match policy.check(&message) {
                Verdict::Forward => {}
                Verdict::Refuse(text) => {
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
                Verdict::Restart(env) => self.restart(spawner, &env)?,
            },
        }
        if method.is_some()
            && let Some(id) = id
        {
            self.in_flight.insert(key(id));
        }
        self.write_server(line);
        Ok(())
    }

    /// Answers a line that cannot be relayed with a JSON-RPC error that has no id.
    fn reject(&mut self, code: i64, message: &str) -> io::Result<()> {
        let error = json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": code, "message": message },
        });
        self.write_client(&error.to_string())
    }

    fn server_line(&mut self, line: &str) -> io::Result<()> {
        if let Ok(message) = serde_json::from_str::<Value>(line)
            && is_response(&message)
            && let Some(id) = message.get("id")
        {
            self.in_flight.remove(&key(id));
        }
        self.write_client(line)
    }

    /// Replaces the server with one started with `env`, replaying the client's handshake.
    fn restart(&mut self, spawner: &mut dyn Spawner, env: &[(String, String)]) -> io::Result<()> {
        // Let the old server finish what it was asked; hold the client's messages meanwhile.
        let deadline = Instant::now() + DRAIN;
        while !self.in_flight.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(Event::ServerLine(generation, line)) if generation == self.generation => {
                    self.server_line(&line)?;
                }
                Ok(Event::ServerClosed(generation)) if generation == self.generation => break,
                Ok(event @ (Event::Client(_) | Event::ClientClosed)) => {
                    self.waiting.push_back(event);
                }
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
            }
        }
        if let Some(mut server) = self.server.take() {
            drop(server.stdin);
            server.handle.stop(Duration::ZERO);
        }
        let abandoned: Vec<String> = self.in_flight.drain().collect();
        for id in abandoned {
            let id: Value = serde_json::from_str(&id).unwrap_or(Value::Null);
            let error = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32603,
                    "message": "sanitaire restarted the server to change its credentials; retry the request",
                },
            });
            self.write_client(&error.to_string())?;
        }
        self.start(spawner, env)?;
        if let Some(mut initialize) = self.initialize.clone() {
            let replay = json!(format!("sanitaire-handshake-{}", self.generation));
            initialize["id"] = replay.clone();
            self.write_server(&initialize.to_string());
            let deadline = Instant::now() + HANDSHAKE;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match self.events.recv_timeout(left) {
                    Ok(Event::ServerLine(generation, line)) if generation == self.generation => {
                        let answered = serde_json::from_str::<Value>(&line)
                            .is_ok_and(|message| is_response(&message) && message["id"] == replay);
                        if answered {
                            break;
                        }
                        // Notifications and requests the new server sends while starting.
                        self.write_client(&line)?;
                    }
                    Ok(Event::ServerClosed(generation)) if generation == self.generation => {
                        return Err(io::Error::other(
                            "the restarted server exited during its handshake",
                        ));
                    }
                    Ok(event @ (Event::Client(_) | Event::ClientClosed)) => {
                        self.waiting.push_back(event);
                    }
                    Ok(_) => {}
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

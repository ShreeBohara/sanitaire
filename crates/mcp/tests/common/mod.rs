//! A fake MCP server that runs in a thread behind in-process pipes, a spawner for it, and a client
//! harness that drives the relay.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    dead_code,
    unreachable_pub,
    missing_docs
)]

use std::{
    collections::VecDeque,
    io::{self, BufRead, BufReader, PipeReader, PipeWriter, Write},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use sanitaire_mcp::proxy::{Handle, Policy, Spawner, Started, Verdict, relay};
use serde_json::{Value, json};

/// What the fake servers did, across restarts.
#[derive(Debug, Default)]
pub struct Record {
    /// The environment each server started with.
    pub environments: Vec<Vec<(String, String)>>,
    /// How many `initialize` requests the servers answered, in all.
    pub initializations: usize,
    /// Tool names called, in order.
    pub calls: Vec<String>,
    /// Which server got which answer to a question of its own.
    pub answers: Vec<(usize, Value)>,
    /// Which server was told that which request is cancelled.
    pub cancelled: Vec<(usize, Value)>,
}

fn value_of(env: &[(String, String)], name: &str) -> String {
    env.iter()
        .find(|(key, _)| key == name)
        .map_or_else(|| "none".to_owned(), |(_, value)| value.clone())
}

fn fake_server(
    stdin: PipeReader,
    mut stdout: PipeWriter,
    env: Vec<(String, String)>,
    generation: usize,
    about: Value,
    record: Arc<Mutex<Record>>,
) -> i32 {
    let mut send = |message: Value| {
        // Valid JSON to a JavaScript server, but not to serde_json's `Value`.
        let line = message
            .to_string()
            .replace(r#""<half>""#, r#""\ud83d""#)
            .replace(r#""<deep>""#, &("[".repeat(200) + &"]".repeat(200)));
        let _ = writeln!(stdout, "{line}");
        let _ = stdout.flush();
    };
    // Like the SDKs, each server numbers its questions from 0.
    let mut asked: Vec<Value> = Vec::new();
    // Calls it answers only when its input has ended.
    let mut last: Vec<Value> = Vec::new();
    for line in BufReader::new(stdin).lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = message["id"].clone();
        match message["method"].as_str() {
            None => {
                record
                    .lock()
                    .unwrap()
                    .answers
                    .push((generation, message["result"].clone()));
                let call = id.as_u64().and_then(|id| asked.get(id as usize));
                if let Some(call) = call {
                    send(json!({ "jsonrpc": "2.0", "id": call, "result": { "content": [] } }));
                }
            }
            Some("notifications/cancelled") => record
                .lock()
                .unwrap()
                .cancelled
                .push((generation, message["params"]["requestId"].clone())),
            Some("initialize") => {
                record.lock().unwrap().initializations += 1;
                send(json!({ "jsonrpc": "2.0", "method": "notifications/message",
                    "params": { "level": "info", "data": format!("server {generation} starting") } }));
                if about.is_null() {
                    send(json!({ "jsonrpc": "2.0", "id": id,
                        "error": { "code": -32603, "message": "not yet" } }));
                    continue;
                }
                let mut result = about.clone();
                result["protocolVersion"] = message["params"]["protocolVersion"].clone();
                send(json!({ "jsonrpc": "2.0", "id": id, "result": result }));
            }
            Some("tools/list") => send(json!({ "jsonrpc": "2.0", "id": id, "result": {
                "tools": [{ "name": "whoami", "inputSchema": { "type": "object" } }] } })),
            Some("tools/call") => {
                let name = message["params"]["name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                record.lock().unwrap().calls.push(name.clone());
                match name.as_str() {
                    "hang" => {}
                    "half" | "deep" => send(json!({ "jsonrpc": "2.0", "id": id,
                        "result": { "odd": format!("<{name}>") } })),
                    // Asks questions no client can answer, and takes them back as badly.
                    "malformed" => {
                        for id in [Value::Null, json!([1]), json!({})] {
                            send(json!({ "jsonrpc": "2.0", "id": id, "method": "ping" }));
                        }
                        for params in [Value::Null, json!("x"), json!([1]), json!(7), json!({})] {
                            send(json!({ "jsonrpc": "2.0",
                                "method": "notifications/cancelled", "params": params }));
                        }
                        send(json!({ "jsonrpc": "2.0", "method": "notifications/cancelled" }));
                        send(json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [] } }));
                    }
                    "ask" => {
                        send(json!({ "jsonrpc": "2.0", "id": asked.len(),
                            "method": "elicitation/create",
                            "params": { "message": format!("question of server {generation}") } }));
                        asked.push(id);
                    }
                    "ask-half" | "ask-deep" => {
                        let odd = name.replace("ask-", "");
                        send(json!({ "jsonrpc": "2.0", "id": asked.len(),
                            "method": "elicitation/create",
                            "params": { "message": format!("<{odd}>") } }));
                        asked.push(id);
                    }
                    "slow" => {
                        thread::sleep(Duration::from_millis(700));
                        send(json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [] } }));
                    }
                    "exit" => return 3,
                    "die" => {
                        thread::sleep(Duration::from_millis(500));
                        return 3;
                    }
                    "last" => last.push(id),
                    _ => send(
                        json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [{
                        "type": "text",
                        "text": format!(
                            "generation={generation} token={} leaked={}",
                            value_of(&env, "GITHUB_TOKEN"),
                            value_of(&env, "SECRET_FROM_PARENT"),
                        ) }] } }),
                    ),
                }
            }
            Some(_) if !id.is_null() => send(json!({ "jsonrpc": "2.0", "id": id,
                "error": { "code": -32601, "message": "not found" } })),
            _ => {}
        }
    }
    for id in last {
        thread::sleep(Duration::from_millis(300));
        send(json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [] } }));
    }
    0
}

struct FakeHandle(Option<JoinHandle<i32>>);

impl Handle for FakeHandle {
    fn ended(&mut self) -> bool {
        self.0.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn stop(&mut self, _grace: Duration) -> Option<i32> {
        self.0.take().and_then(|thread| thread.join().ok())
    }
}

/// Starts fake servers.
#[derive(Clone, Default)]
pub struct FakeSpawner {
    pub record: Arc<Mutex<Record>>,
    /// The version every server gives, instead of its place among them.
    pub version: Option<String>,
    /// What every server says about its use.
    pub instructions: String,
    /// The title every server gives itself.
    pub title: String,
    /// Something each server says it can do, by its place among them.
    pub abilities: Vec<&'static str>,
    /// Whether the first server answers the handshake with an error.
    pub refuses: bool,
    /// How many servers can be started, if not any number.
    pub limit: Option<usize>,
    /// How many servers after the first exit as soon as they start.
    pub broken: Arc<std::sync::atomic::AtomicUsize>,
}

impl Spawner for FakeSpawner {
    fn spawn(&mut self, env: &[(String, String)]) -> io::Result<Started> {
        let (server_in, client_to_server) = io::pipe()?;
        let (server_to_client, server_out) = io::pipe()?;
        let generation = {
            let mut record = self.record.lock().unwrap();
            if self.limit == Some(record.environments.len()) {
                return Err(io::Error::other("no more servers"));
            }
            record.environments.push(env.to_vec());
            record.environments.len()
        };
        let (env, record) = (env.to_vec(), self.record.clone());
        let version = self
            .version
            .clone()
            .unwrap_or_else(|| generation.to_string());
        let about = json!({
            "capabilities": { "tools": {}, "experimental": { "x": self.abilities.get(generation - 1) } },
            "instructions": self.instructions,
            "serverInfo": { "name": "fake", "title": self.title, "version": version },
        });
        let about = if self.refuses && generation == 1 {
            Value::Null
        } else {
            about
        };
        let broken = generation > 1
            && self
                .broken
                .try_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |left| left.checked_sub(1),
                )
                .is_ok();
        let thread = thread::spawn(move || {
            if broken {
                return 1;
            }
            fake_server(server_in, server_out, env, generation, about, record)
        });
        Ok(Started {
            stdin: Box::new(client_to_server),
            stdout: Box::new(server_to_client),
            stderr: None,
            handle: Box::new(FakeHandle(Some(thread))),
        })
    }
}

/// A policy that starts with a fixed environment and answers calls from a script.
pub struct Scripted {
    pub first: Vec<(String, String)>,
    pub verdicts: VecDeque<Verdict>,
    /// How many ticks it was told about.
    pub ticks: Arc<std::sync::atomic::AtomicUsize>,
    /// How many of them had come at each of its questions.
    pub ticks_by_question: Arc<Mutex<Vec<usize>>>,
    /// How many of them came before the last restart was done.
    pub ticks_by_restart: Arc<std::sync::atomic::AtomicUsize>,
    /// What it was told about each restart.
    pub restarts: Arc<Mutex<Vec<Option<String>>>>,
    /// How many times it was told that relaying ended.
    pub finished: Arc<std::sync::atomic::AtomicUsize>,
}

impl Scripted {
    pub fn new(first: Vec<(String, String)>, verdicts: VecDeque<Verdict>) -> Self {
        Self {
            first,
            verdicts,
            ticks: Arc::default(),
            ticks_by_question: Arc::default(),
            ticks_by_restart: Arc::default(),
            restarts: Arc::default(),
            finished: Arc::default(),
        }
    }
}

impl Policy for Scripted {
    fn first_environment(&mut self) -> Vec<(String, String)> {
        self.first.clone()
    }

    fn check(&mut self, _message: &Value, _busy: bool) -> Verdict {
        let ticks = self.ticks.load(std::sync::atomic::Ordering::SeqCst);
        self.ticks_by_question.lock().unwrap().push(ticks);
        self.verdicts.pop_front().unwrap_or(Verdict::Forward)
    }

    fn tick(&mut self) {
        self.ticks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn restarted(&mut self, changed: Option<&str>) {
        let ticks = self.ticks.load(std::sync::atomic::Ordering::SeqCst);
        self.ticks_by_restart
            .store(ticks, std::sync::atomic::Ordering::SeqCst);
        self.restarts
            .lock()
            .unwrap()
            .push(changed.map(str::to_owned));
    }

    fn finish(&mut self) {
        self.finished
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A client talking to a relay that runs in a thread.
pub struct Client {
    to_relay: Option<PipeWriter>,
    from_relay: Receiver<Value>,
    pub relay: Option<JoinHandle<io::Result<i32>>>,
    next: u64,
}

impl Client {
    /// Starts a relay with `policy` and `spawner`.
    pub fn start(
        mut policy: impl Policy + Send + 'static,
        mut spawner: impl Spawner + Send + 'static,
    ) -> Self {
        let (relay_in, to_relay) = io::pipe().unwrap();
        let (from_relay_reader, mut relay_out) = io::pipe().unwrap();
        let relay = thread::spawn(move || {
            relay(
                Box::new(relay_in),
                &mut relay_out,
                &mut spawner,
                &mut policy,
            )
        });
        let (sender, from_relay) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(from_relay_reader).lines() {
                let Ok(line) = line else { break };
                // As text if it is one that `Value` does not take.
                let message = serde_json::from_str(&line).unwrap_or(Value::String(line));
                if sender.send(message).is_err() {
                    break;
                }
            }
        });
        Self {
            to_relay: Some(to_relay),
            from_relay,
            relay: Some(relay),
            next: 1,
        }
    }

    /// Sends a raw line.
    pub fn send_raw(&mut self, line: &str) {
        let to_relay = self.to_relay.as_mut().unwrap();
        writeln!(to_relay, "{line}").unwrap();
        to_relay.flush().unwrap();
    }

    pub fn send(&mut self, message: &Value) {
        let to_relay = self.to_relay.as_mut().unwrap();
        writeln!(to_relay, "{message}").unwrap();
        to_relay.flush().unwrap();
    }

    /// Sends a request and returns its id.
    pub fn request(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next;
        self.next += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        id
    }

    /// The next message from the relay.
    pub fn recv(&self) -> Value {
        self.from_relay
            .recv_timeout(Duration::from_secs(30))
            .expect("the relay answered in time")
    }

    /// Messages until the response to `id`, which is returned last.
    pub fn until(&self, id: u64) -> Vec<Value> {
        let mut seen = Vec::new();
        loop {
            let message = self.recv();
            let done = message["id"] == json!(id);
            seen.push(message);
            if done {
                return seen;
            }
        }
    }

    /// Performs the MCP handshake; returns what the client saw.
    pub fn handshake(&mut self) -> Vec<Value> {
        let id = self.request(
            "initialize",
            json!({ "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "test", "version": "0" } }),
        );
        let seen = self.until(id);
        self.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        seen
    }

    /// Calls a tool and returns the response.
    pub fn call(&mut self, tool: &str) -> Value {
        let id = self.request("tools/call", json!({ "name": tool, "arguments": {} }));
        self.until(id).pop().unwrap()
    }

    /// Closes the client side and returns the relay's exit code.
    pub fn close(self) -> i32 {
        self.leave().unwrap()
    }

    /// Closes the client side and returns how the relay ended.
    pub fn leave(mut self) -> io::Result<i32> {
        drop(self.to_relay.take());
        self.relay.take().unwrap().join().unwrap()
    }
}

/// The text of a tool result.
pub fn text(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Whether a tool result is an error.
pub fn is_error(response: &Value) -> bool {
    response["result"]["isError"] == json!(true)
}

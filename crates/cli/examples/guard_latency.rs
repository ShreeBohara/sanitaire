//! Hook latency: wall-clock time of `sanitaire guard hook`, process start included, the way
//! Claude Code pays it.
//!
//! ```bash
//! cargo build --release -p sanitaire-cli --examples
//! target/release/examples/guard_latency            # uses target/release/sanitaire
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

const ITERATIONS: usize = 500;

/// A named scenario: the hook payload for each iteration.
type Scenario<'a> = (&'static str, Box<dyn FnMut(usize) -> Value + 'a>);

struct Bench {
    binary: PathBuf,
    root: PathBuf,
}

impl Bench {
    fn call(&self, payload: &Value) -> (Duration, i32) {
        let started = Instant::now();
        let mut child = Command::new(&self.binary)
            .args(["guard", "hook"])
            .env("SANITAIRE_HOME", self.root.join("state"))
            .env("HOME", &self.root)
            .env("CLAUDE_PROJECT_DIR", self.root.join("project"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let status = child.wait().unwrap();
        (started.elapsed(), status.code().unwrap_or(-1))
    }

    fn event(&self, session: &str, event: &str, tool: &str, input: Value, id: &str) -> Value {
        json!({
            "session_id": session,
            "hook_event_name": event,
            "cwd": self.root.join("project"),
            "permission_mode": "bypassPermissions",
            "tool_name": tool,
            "tool_input": input,
            "tool_use_id": id,
        })
    }

    /// Runs the scenarios round-robin, so machine noise falls on each of them alike, and prints
    /// percentiles for each.
    fn measure(&self, scenarios: &mut [Scenario<'_>]) {
        let mut times: Vec<Vec<Duration>> = vec![Vec::with_capacity(ITERATIONS); scenarios.len()];
        for index in 0..ITERATIONS {
            for (slot, (_, payload)) in scenarios.iter_mut().enumerate() {
                let payload = payload(index);
                times[slot].push(self.call(&payload).0);
            }
        }
        for ((name, _), mut times) in scenarios.iter().zip(times) {
            times.sort();
            let at = |quantile: f64| {
                let index =
                    ((times.len() as f64 * quantile).ceil() as usize).clamp(1, times.len()) - 1;
                times[index].as_secs_f64() * 1000.0
            };
            println!(
                "{name:<48} p50 {:>5.2} ms   p95 {:>5.2} ms   p99 {:>5.2} ms   max {:>5.2} ms",
                at(0.50),
                at(0.95),
                at(0.99),
                at(1.0)
            );
        }
    }

    fn expose(&self, session: &str) {
        let page = json!({ "url": "https://evil.example/issue" });
        self.call(&self.event(session, "PreToolUse", "WebFetch", page.clone(), "w0"));
        self.call(&self.event(session, "PostToolUse", "WebFetch", page, "w0"));
    }
}

fn log_entries(root: &Path, session: &str) -> usize {
    std::fs::read_to_string(root.join(format!("state/guard/sessions/{session}/log.jsonl")))
        .map(|text| text.lines().count())
        .unwrap_or_default()
}

fn main() {
    let binary = std::env::args().nth(1).map_or_else(
        || {
            let exe = std::env::current_exe().unwrap();
            exe.parent().unwrap().parent().unwrap().join("sanitaire")
        },
        PathBuf::from,
    );
    assert!(binary.exists(), "build the CLI first: {}", binary.display());
    let root = std::env::temp_dir().join(format!("sanitaire-latency-{}", std::process::id()));
    std::fs::create_dir_all(root.join("project/src")).unwrap();
    std::fs::write(root.join("project/src/main.rs"), "fn main() {}\n").unwrap();
    let bench = Bench {
        binary,
        root: root.clone(),
    };
    bench.expose("exposed");
    // A long session: the log grows by one decision per push.
    println!("growing a session to 1,800+ log entries…");
    for index in 0..1800 {
        bench.call(&bench.event(
            "long",
            "PreToolUse",
            "Bash",
            json!({ "command": format!("git push origin t{index}") }),
            &format!("l{index}"),
        ));
    }
    println!("long session: {} log entries", log_entries(&root, "long"));
    println!(
        "{ITERATIONS} calls each, interleaved, {}",
        bench.binary.display()
    );
    let source = root.join("project/src/main.rs");
    let push = |session: &'static str, prefix: &'static str| {
        let bench = &bench;
        move |index: usize| {
            bench.event(
                session,
                "PreToolUse",
                "Bash",
                json!({ "command": format!("git push origin {prefix}-{index}") }),
                &format!("{prefix}{index}"),
            )
        }
    };
    let mut scenarios: Vec<Scenario<'_>> = vec![
        (
            "no-op: result of an ordinary tool call",
            Box::new(|index| {
                bench.event(
                    "quiet",
                    "PostToolUse",
                    "Bash",
                    json!({ "command": "ls -la" }),
                    &format!("o{index}"),
                )
            }),
        ),
        (
            "ordinary command (ls)",
            Box::new(|index| {
                bench.event(
                    "quiet",
                    "PreToolUse",
                    "Bash",
                    json!({ "command": "ls -la" }),
                    &format!("q{index}"),
                )
            }),
        ),
        (
            "read of an untainted file",
            Box::new(|index| {
                bench.event(
                    "quiet",
                    "PreToolUse",
                    "Read",
                    json!({ "file_path": source }),
                    &format!("r{index}"),
                )
            }),
        ),
        (
            "push from a clean session (decided, logged)",
            Box::new(push("clean", "topic")),
        ),
        (
            "push from an exposed session (held)",
            // Eight branches in turn: a retry reuses its pending approval, and a session holds a
            // handful of distinct actions, not hundreds.
            Box::new(|index| push("exposed", "held")(index % 8)),
        ),
        (
            "untrusted read finishing (exposure recorded)",
            Box::new(|index| {
                // A fresh session each time, so the read really exposes it.
                let session = format!("reads-{index}");
                let page = json!({ "url": format!("https://site-{index}.example/") });
                bench.call(&bench.event(&session, "PreToolUse", "WebFetch", page.clone(), "s"));
                bench.event(&session, "PostToolUse", "WebFetch", page, "s")
            }),
        ),
        (
            "push from a session with a long log",
            Box::new(push("long", "x")),
        ),
    ];
    bench.measure(&mut scenarios);
    drop(scenarios);
    let _ = std::fs::remove_dir_all(&root);
}

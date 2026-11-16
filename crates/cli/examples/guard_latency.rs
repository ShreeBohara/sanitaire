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

const ITERATIONS: usize = 200;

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

    fn measure(&self, name: &str, mut payload: impl FnMut(usize) -> Value) {
        let mut times: Vec<Duration> = (0..ITERATIONS)
            .map(|index| self.call(&payload(index)).0)
            .collect();
        times.sort();
        let at = |quantile: f64| {
            let index = ((times.len() as f64 * quantile).ceil() as usize).clamp(1, times.len()) - 1;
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
    println!("{ITERATIONS} calls each, {}", bench.binary.display());

    bench.measure("ordinary command (ls)", |index| {
        bench.event(
            "quiet",
            "PreToolUse",
            "Bash",
            json!({ "command": "ls -la" }),
            &format!("q{index}"),
        )
    });
    bench.measure("read of an untainted file", |index| {
        bench.event(
            "quiet",
            "PreToolUse",
            "Read",
            json!({ "file_path": root.join("project/src/main.rs") }),
            &format!("r{index}"),
        )
    });
    bench.measure("result of an ordinary tool call", |index| {
        bench.event(
            "quiet",
            "PostToolUse",
            "Bash",
            json!({ "command": "ls -la" }),
            &format!("q{index}"),
        )
    });
    bench.measure("push from a clean session (decided, logged)", |index| {
        bench.event(
            "clean",
            "PreToolUse",
            "Bash",
            json!({ "command": format!("git push origin topic-{index}") }),
            &format!("p{index}"),
        )
    });
    bench.expose("exposed");
    bench.measure("push from an exposed session (held)", |index| {
        bench.event(
            "exposed",
            "PreToolUse",
            "Bash",
            json!({ "command": format!("git push origin topic-{index}") }),
            &format!("p{index}"),
        )
    });
    bench.measure("untrusted read finishing (exposure recorded)", |index| {
        // A fresh session each time, so the read really exposes it.
        let session = format!("reads-{index}");
        let page = json!({ "url": format!("https://site-{index}.example/") });
        bench.call(&bench.event(&session, "PreToolUse", "WebFetch", page.clone(), "s"));
        bench.event(&session, "PostToolUse", "WebFetch", page, "s")
    });
    // A long session: the clean session's log has grown by one decision per push.
    for index in 0..1800 {
        bench.call(&bench.event(
            "long",
            "PreToolUse",
            "Bash",
            json!({ "command": format!("git push origin t{index}") }),
            &format!("l{index}"),
        ));
        if index == 0 {
            println!("growing a session to 1,800+ log entries…");
        }
    }
    println!("long session: {} log entries", log_entries(&root, "long"));
    bench.measure("push from a session with a long log", |index| {
        bench.event(
            "long",
            "PreToolUse",
            "Bash",
            json!({ "command": format!("git push origin x{index}") }),
            &format!("x{index}"),
        )
    });
    let _ = std::fs::remove_dir_all(&root);
}

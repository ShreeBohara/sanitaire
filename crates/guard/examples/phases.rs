//! Where a slow-path hook call spends its time, measured in process.
//!
//! ```bash
//! cargo run --release -p sanitaire-guard --example phases
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::time::Instant;

use sanitaire_guard::{Env, config::Config, engine, store::Store};
use sanitaire_kernel::Kernel;
use serde_json::json;

fn time<T>(label: &str, runs: u32, mut work: impl FnMut() -> T) -> T {
    let started = Instant::now();
    let mut last = None;
    for _ in 0..runs {
        last = Some(work());
    }
    println!(
        "{label:<44} {:>8.3} ms",
        started.elapsed().as_secs_f64() * 1000.0 / f64::from(runs)
    );
    last.unwrap()
}

fn main() {
    let root = std::env::temp_dir().join(format!("sanitaire-phases-{}", std::process::id()));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let env = Env {
        state: root.join("state"),
        home: Some(root.to_string_lossy().into_owned()),
        project: Some(root.join("project").to_string_lossy().into_owned()),
        now_ms: engine::now_ms(),
    };
    let push = |session: &str, index: usize| {
        json!({
            "session_id": session,
            "hook_event_name": "PreToolUse",
            "cwd": root.join("project"),
            "permission_mode": "bypassPermissions",
            "tool_name": "Bash",
            "tool_input": { "command": format!("git push origin t{index}") },
            "tool_use_id": format!("p{index}"),
        })
        .to_string()
    };
    for (session, entries) in [("short", 20usize), ("long", 1800)] {
        for index in 0..entries {
            let _ = sanitaire_guard::run_hook(&push(session, index), &env);
        }
        let store = Store::new(&env.state);
        let config = Config::default();
        println!(
            "-- session with {} log entries",
            store.lock(session).unwrap().read_log().unwrap().len()
        );
        time("kernel without history (Cedar setup)", 20, || {
            Kernel::new(engine::kernel_config(&store, session, &config).unwrap()).unwrap()
        });
        let entries = time("read the log", 20, || {
            store.lock(session).unwrap().read_log().unwrap()
        });
        time("resume (verify chain + replay)", 20, || {
            Kernel::resume(
                engine::kernel_config(&store, session, &config).unwrap(),
                entries.clone(),
            )
            .unwrap()
        });
        time("verify chain only", 20, || {
            sanitaire_kernel::evidence::verify_chain(&entries)
        });
        time("full hook call (push, decided)", 20, || {
            sanitaire_guard::run_hook(&push(session, 99_999), &env)
        });
    }
    let _ = std::fs::remove_dir_all(&root);
}

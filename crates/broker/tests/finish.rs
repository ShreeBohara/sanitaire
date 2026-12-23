//! Every requested revocation is finished: a request that never reached the queue, one the broker
//! could not carry out yet, and one whose session has ended (ADR-0024).

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod support;

use std::{
    io::Read as _,
    net::TcpListener,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use sanitaire_broker::{
    Broker, BrokerRevoker, CredentialRequest, IssueRequest,
    ledger::{GuardSession, Issue, Issuing, Ledger},
    receipt,
};
use sanitaire_guard::{
    NoRevoker,
    engine::now_ms,
    ops::{self, Closing, Probe, SealedLog},
};
use sanitaire_schema::{DelegationFacts, LogEntry};
use serde_json::{Value, json};
use support::{Fixture, call_until, within_three_tries};

const SESSION: &str = "3c1e9a52-6f0d-4b7a-9d28-7e5f4a3b2c10";
const LATER: &str = "b7d40f6e-1c92-4e35-8a6b-0f9e8d7c6b5a";
const HOUR: u64 = 3_600_000;
const BUDGET: Duration = Duration::from_secs(3);

fn broker(fixture: &Fixture) -> Broker {
    Broker::open(&fixture.env).unwrap().expect("broker.toml")
}

fn issue_to(fixture: &Fixture, session: &str, credential: &str) -> String {
    broker(fixture)
        .issue(&IssueRequest {
            credential: credential.to_owned(),
            session: session.to_owned(),
            holder: None,
            parent: None,
            delegation: None,
        })
        .unwrap()
        .grant
        .id
}

fn grant_path(fixture: &Fixture, id: &str) -> PathBuf {
    fixture.env.state.join(format!("broker/grants/{id}.json"))
}

fn grant(fixture: &Fixture, id: &str) -> Value {
    serde_json::from_slice(&std::fs::read(grant_path(fixture, id)).unwrap()).unwrap()
}

fn change(fixture: &Fixture, id: &str, edit: impl Fn(&mut Value)) {
    let mut value = grant(fixture, id);
    edit(&mut value);
    std::fs::write(grant_path(fixture, id), value.to_string()).unwrap();
}

fn queue(fixture: &Fixture, session: &str) -> PathBuf {
    let dir = fixture.env.store().session_dir(session);
    std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("revocations"))
        })
        .expect("a queue")
}

/// What the user reads of a hook's answer. JSON doubles the backslashes of a Windows path.
fn message(stdout: &str) -> String {
    let answer: Value = serde_json::from_str(stdout).unwrap_or_default();
    answer["systemMessage"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Any hook call that reads nothing.
fn call(fixture: &Fixture, session: &str) -> String {
    fixture
        .hook(session, "Stop", &json!({ "stop_hook_active": false }))
        .stdout
}

/// How many receipts were written. One being written has another name until it is whole.
fn receipts(fixture: &Fixture) -> usize {
    let whole = |path: std::path::PathBuf| path.extension().is_some_and(|end| end == "json");
    std::fs::read_dir(fixture.env.state.join("broker/receipts")).map_or(0, |entries| {
        entries
            .flatten()
            .filter(|entry| whole(entry.path()))
            .count()
    })
}

fn verified(fixture: &Fixture, id: &str) -> bool {
    grant(fixture, id)["revocation"]["verified_ms"].is_u64()
}

/// GitHub honors no token any more.
fn github_forgets(fixture: &Fixture) {
    for token in fixture.github.state.lock().unwrap().tokens.values_mut() {
        token.revoked = true;
        token.lag = 0;
    }
}

// ----- Requests that never reached the broker ---------------------------------------------------

/// The guard writes its log, then the queue. A hook killed in between leaves no queue.
#[test]
fn a_request_missing_from_the_queue_is_carried_out_on_the_next_call() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web_with(SESSION, &NoRevoker);
    std::fs::remove_file(queue(&fixture, SESSION)).unwrap();
    call(&fixture, SESSION);
    assert!(verified(&fixture, &id), "{}", grant(&fixture, &id));
    assert_eq!(fixture.github.live_tokens(), 0);
    assert_eq!(receipts(&fixture), 1);
}

#[test]
fn a_request_an_ended_session_lost_is_carried_out_by_the_next_session() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web_with(SESSION, &NoRevoker);
    std::fs::remove_file(queue(&fixture, SESSION)).unwrap();
    fixture.start(LATER);
    call_until(&fixture, LATER, || verified(&fixture, &id));
    assert!(verified(&fixture, &id), "{}", grant(&fixture, &id));
}

/// So does `broker verify`, which reports it open while the server does not answer.
#[test]
fn a_request_missing_from_the_queue_is_found_by_verify() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web_with(SESSION, &NoRevoker);
    std::fs::remove_file(queue(&fixture, SESSION)).unwrap();
    fixture.github.state.lock().unwrap().probe_status = Some(502);
    let reports = broker(&fixture).cascade_all(Duration::from_millis(300));
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].pending.len(), 1, "{reports:?}");

    fixture.github.state.lock().unwrap().probe_status = None;
    let reports = broker(&fixture).cascade_all(Duration::from_secs(5));
    assert_eq!(reports[0].verified.len(), 1, "{reports:?}");
    assert!(verified(&fixture, &id), "{}", grant(&fixture, &id));
}

/// And so it does when the broker has looked at that log before, but its record does not say so.
#[test]
fn a_request_the_broker_lost_track_of_is_found_by_verify() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    fixture.github.state.lock().unwrap().probe_status = Some(502);
    fixture.read_web(SESSION);
    let _ = std::fs::remove_file(queue(&fixture, SESSION));
    std::fs::remove_dir_all(fixture.env.state.join("broker/pending")).unwrap();
    change(&fixture, &id, |grant| grant["revocation"] = Value::Null);
    assert_eq!(broker(&fixture).still_open().0.len(), 1);

    fixture.github.state.lock().unwrap().probe_status = None;
    let _ = broker(&fixture).cascade_all(Duration::from_secs(5));
    assert!(verified(&fixture, &id), "{}", grant(&fixture, &id));
    assert_eq!(broker(&fixture).still_open(), (Vec::new(), Vec::new()));
}

/// A queue that cannot be parsed reads as an empty one. The log still names the request, so it is
/// carried out, and its secret is not taken for one nobody asked about.
#[test]
fn a_request_in_a_damaged_queue_is_carried_out() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web_with(SESSION, &NoRevoker);
    std::fs::write(queue(&fixture, SESSION), "{\"credentials\":[\"cred").unwrap();
    change(&fixture, &id, |grant| {
        grant["expires_ms"] = json!(now_ms() - 25 * HOUR);
    });
    github_forgets(&fixture);
    call(&fixture, SESSION);
    let probes = fixture
        .github
        .server
        .count("GET", "/installation/repositories");
    assert!(probes >= 1, "the secret was still there to probe with");
    assert!(verified(&fixture, &id), "{}", grant(&fixture, &id));
}

#[test]
fn a_grant_that_cannot_be_read_stays_open_until_it_can() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    let kept = std::fs::read(grant_path(&fixture, &id)).unwrap();
    std::fs::write(grant_path(&fixture, &id), "{").unwrap();
    let notice = fixture.read_web(SESSION).stdout;
    assert!(notice.contains(&id), "{notice}");
    assert_eq!(fixture.github.live_tokens(), 1);
    assert!(fixture.env.store().has_queued_revocations(SESSION));

    std::fs::write(grant_path(&fixture, &id), kept).unwrap();
    let report = broker(&fixture).cascade(SESSION, BUDGET);
    assert_eq!(report.verified.len(), 1, "{report:?}");
    assert_eq!(fixture.github.live_tokens(), 0);
}

/// One grant or session that cannot be dealt with does not keep the others from being revoked.
#[test]
fn one_failure_does_not_stop_the_other_revocations() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    fixture.start(LATER);
    let ids = [SESSION, LATER].map(|session| issue_to(&fixture, session, "shop-push"));
    // Whichever session comes first, the other's request is made.
    let first = SESSION.min(LATER);
    let log = fixture.env.store().session_dir(first).join("log.jsonl");
    std::fs::write(log, "{\n{\n").unwrap();
    let mut asked = vec!["g-unknown".to_owned()];
    asked.extend(ids);
    let reports = broker(&fixture).revoke(&asked, BUDGET).unwrap();
    // Not even the one whose log cannot take the request, but that is an error to repair.
    assert_eq!(fixture.github.live_tokens(), 0, "{reports:?}");
    let errors: Vec<&String> = reports.iter().flat_map(|report| &report.errors).collect();
    assert!(
        errors.iter().any(|error| error.contains("g-unknown"))
            && errors.iter().any(|error| error.contains(first)),
        "{errors:?}"
    );
}

/// Whoever runs the broker can tell a run that found nothing from one that could not look.
#[test]
fn a_run_says_whether_it_read_the_log() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    assert!(broker(&fixture).cascade(SESSION, BUDGET).log_read);
    let log = fixture.env.store().session_dir(SESSION).join("log.jsonl");
    std::fs::write(log, "{\n{\n").unwrap();
    assert!(!broker(&fixture).cascade(SESSION, BUDGET).log_read);
}

/// A session whose log takes the grant, and then reports that it did not. With something to do
/// first, it does that and does not take the grant at all.
struct FailsAfterRecording<'a>(GuardSession<'a>, Option<&'a dyn Fn()>);

struct Failing<'a>(Box<dyn Issuing + 'a>, Option<&'a dyn Fn()>);

impl Issuing for Failing<'_> {
    fn holder(&self) -> &str {
        self.0.holder()
    }
    fn delegation(&self) -> Option<&DelegationFacts> {
        self.0.delegation()
    }
    fn record(self: Box<Self>, journal: Value) -> Result<String, String> {
        if let Some(first) = self.1 {
            first();
        } else {
            self.0.record(journal)?;
        }
        Err("the disk is full".to_owned())
    }
}

impl Ledger for FailsAfterRecording<'_> {
    fn id(&self) -> &str {
        self.0.id()
    }
    fn begin_issue(&self, issue: &Issue) -> Result<Box<dyn Issuing + '_>, String> {
        Ok(Box::new(Failing(self.0.begin_issue(issue)?, self.1)))
    }
    fn revoke_credentials(&self, ids: &[String], backend: &str) -> Result<Vec<String>, String> {
        self.0.revoke_credentials(ids, backend)
    }
    fn queued_revocations(&self) -> Result<Vec<String>, String> {
        self.0.queued_revocations()
    }
    fn record_probes(&self, probes: &[Probe]) -> Result<(), String> {
        self.0.record_probes(probes)
    }
    fn close_revocations(&self, closings: &[Closing]) -> Result<(), String> {
        self.0.close_revocations(closings)
    }
    fn entries(&self) -> Result<Vec<LogEntry>, String> {
        self.0.entries()
    }
    fn dequeue_revocations(&self, done: &[String]) -> Result<(), String> {
        self.0.dequeue_revocations(done)
    }
    fn seal_log(&self) -> Result<SealedLog, String> {
        self.0.seal_log()
    }
}

#[test]
fn a_grant_the_log_names_although_recording_it_failed_can_still_be_revoked() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let broker = broker(&fixture);
    let error = broker
        .issue_in(
            &FailsAfterRecording(GuardSession::new(&fixture.env, SESSION), None),
            &CredentialRequest {
                credential: "shop-push".to_owned(),
                holder: None,
                parent: None,
                delegation: None,
            },
        )
        .unwrap_err();
    assert!(error.contains("it was revoked again"), "{error}");
    let kept = broker.store().read_grants().0;
    assert_eq!(kept.len(), 1, "its record is kept");
    assert!(kept[0].failed.is_some());
    assert!(verified(&fixture, &kept[0].id));

    // The log names it all the same, so the fence asks for it, and the log then has the proof.
    fixture.read_web(SESSION);
    assert_eq!(broker.still_open().0, []);
    let standing = broker.standing(SESSION).unwrap();
    assert_eq!(standing.len(), 1);
    assert_eq!(standing[0].outcome, receipt::Outcome::ProvenDead);
    assert_eq!(receipts(&fixture), 1);
}

/// Waits until GitHub was asked to revoke a token: whoever asked has read the grants by then, and
/// holds the broker's lock.
fn a_token_is_revoked(fixture: &Fixture) {
    let started = Instant::now();
    let revoked = || {
        let state = fixture.github.state.lock().unwrap();
        state.tokens.values().any(|token| token.revoked)
    };
    while !revoked() {
        assert!(started.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Exposes the session while GitHub mints it a credential, and lets the first `failing` tries to
/// revoke that fail. Returns the refusal and the grant's id.
fn refused_after_minting(fixture: &Arc<Fixture>, failing: usize) -> (String, String) {
    let exposed = fixture.clone();
    *fixture.github.at_mint.lock().unwrap() = Some(Box::new(move || {
        exposed.read_web_with(SESSION, &NoRevoker);
        exposed.github.state.lock().unwrap().fail_revokes = failing;
    }));
    let refusal = broker(fixture)
        .issue(&IssueRequest {
            credential: "shop-push".to_owned(),
            session: SESSION.to_owned(),
            holder: None,
            parent: None,
            delegation: None,
        })
        .unwrap_err();
    assert!(refusal.contains("the gate refuses"), "{refusal}");
    let grants = broker(fixture).store().read_grants().0;
    let refused = grants.iter().find(|grant| grant.failed.is_some());
    (refusal, refused.unwrap().id.clone())
}

/// It was minted, the gate then refused it, and one try to revoke it is not enough.
#[test]
fn a_refused_credential_stays_open_until_a_probe_shows_it_dead() {
    // Who finishes it: the session's next hook, another session's, or `broker verify`; the last two
    // even if the note that something is pending is lost.
    for finisher in ["own hook", "another session", "verify"] {
        let fixture = Arc::new(Fixture::new());
        fixture.start(SESSION);
        let (refusal, id) = refused_after_minting(&fixture, 1);
        assert!(refusal.contains("not proven revoked yet"), "{refusal}");
        assert!(!refusal.contains("was revoked again"), "{refusal}");
        assert_eq!(fixture.github.live_tokens(), 1);
        let broker = broker(&fixture);
        let node = broker.store().grant(&id).unwrap().unwrap().node;
        assert_eq!(broker.still_open().0, [(SESSION.to_owned(), node.clone())]);
        std::thread::sleep(Duration::from_millis(300));
        if finisher == "own hook" {
            call(&fixture, SESSION);
        } else {
            std::fs::remove_dir_all(fixture.env.state.join("broker").join("pending")).unwrap();
            if finisher == "verify" {
                let reports = broker.cascade_all(BUDGET);
                assert!(reports.iter().all(|r| r.errors.is_empty()), "{reports:?}");
            } else {
                fixture.start(LATER);
                call_until(&fixture, LATER, || verified(&fixture, &id));
            }
        }
        assert_eq!(fixture.github.live_tokens(), 0, "{finisher}");
        assert!(verified(&fixture, &id), "{finisher}");
        assert_eq!(broker.still_open().0, [], "{finisher}");
        // The log never named it, so it says nothing about it.
        assert!(broker.standing(SESSION).unwrap().is_empty());
        assert!(!broker.has_work(&GuardSession::new(&fixture.env, SESSION)));
    }
}

#[test]
fn a_refused_credential_can_be_revoked_by_hand() {
    let fixture = Arc::new(Fixture::new());
    fixture.start(SESSION);
    let (_, id) = refused_after_minting(&fixture, 1);
    // Records written before their revocation was requested at once have none.
    change(&fixture, &id, |grant| {
        grant.as_object_mut().unwrap().remove("revocation");
    });
    let ids = std::slice::from_ref(&id);
    let reports = broker(&fixture).revoke(ids, BUDGET).unwrap();
    assert!(reports[0].errors.is_empty(), "{reports:?}");
    assert_eq!(reports[0].verified.len(), 1, "{reports:?}");
    assert_eq!(fixture.github.live_tokens(), 0);
}

/// The other process read the grant's record when it was saved, before the grant was refused.
#[test]
fn a_credential_another_broker_process_saw_before_it_was_refused_stays_pending() {
    let fixture = Arc::new(Fixture::new());
    fixture.start(SESSION);
    // Once revoked, its probes see it live for almost 8 s.
    fixture.github.state.lock().unwrap().lag = 5;
    let old = issue_to(&fixture, SESSION, "shop-read");
    fixture.github.state.lock().unwrap().lag = 0;
    let working = std::cell::Cell::new(None);
    let watched = fixture.clone();
    let meanwhile = || {
        let (fixture, old) = (fixture.clone(), old.clone());
        working.set(Some(std::thread::spawn(move || {
            broker(&fixture).revoke(&[old], Duration::from_secs(20))
        })));
        a_token_is_revoked(&watched);
    };
    broker(&fixture)
        .issue_in(
            &FailsAfterRecording(GuardSession::new(&fixture.env, SESSION), Some(&meanwhile)),
            &CredentialRequest {
                credential: "shop-push".to_owned(),
                holder: None,
                parent: None,
                delegation: None,
            },
        )
        .unwrap_err();
    let working = working.take().unwrap();
    assert!(!working.is_finished());
    working.join().unwrap().unwrap();
    assert_eq!(broker(&fixture).still_open().0.len(), 1);
    let (pending, _) = broker(&fixture).store().pending();
    assert_eq!(pending.len(), 1, "{pending:?}");
}

/// Another broker process holds the lock for longer than a refusal waits, and at its end notes that
/// nothing is pending in the session.
#[test]
fn a_credential_refused_while_another_broker_process_works_stays_pending() {
    let fixture = Arc::new(Fixture::new());
    fixture.start(SESSION);
    // Once revoked, its probes see it live for almost 8 s.
    fixture.github.state.lock().unwrap().lag = 5;
    let old = issue_to(&fixture, SESSION, "shop-read");
    fixture.github.state.lock().unwrap().lag = 0;
    let long = Duration::from_secs(20);
    let id = std::thread::scope(|scope| {
        let working = scope.spawn(|| broker(&fixture).revoke(std::slice::from_ref(&old), long));
        a_token_is_revoked(&fixture);
        let (refusal, id) = refused_after_minting(&fixture, 0);
        assert!(!working.is_finished());
        assert!(refusal.contains("not proven revoked yet"), "{refusal}");
        // It was tried all the same.
        assert_eq!(fixture.github.live_tokens(), 0);
        working.join().unwrap().unwrap();
        id
    });
    assert!(verified(&fixture, &old));
    assert!(!verified(&fixture, &id));
    let (pending, _) = broker(&fixture).store().pending();
    assert_eq!(pending.len(), 1, "{pending:?}");
}

/// Opening a session in the last hour of its delegation renews that, each time it is opened.
#[test]
fn a_session_whose_delegation_is_about_to_expire_gets_a_credential() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut env = fixture.env.clone();
    env.now_ms += 7 * 24 * HOUR - HOUR / 2;
    let broker = Broker::open(&env).unwrap().unwrap();
    let issued = broker.issue(&IssueRequest {
        credential: "shop-push".to_owned(),
        session: SESSION.to_owned(),
        holder: None,
        parent: None,
        delegation: None,
    });
    assert!(issued.is_ok(), "{:?}", issued.err());
}

/// A renewal happens while the agent works. Whatever a slow server takes to mint, the session's hooks
/// go on, and one that exposes the session in the meantime costs it the new credential.
#[test]
fn a_session_is_not_locked_while_a_credential_is_minted_and_exposure_in_between_counts() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (sender, asked) = mpsc::channel();
    *fixture.github.at_mint.lock().unwrap() = Some(Box::new(move || {
        let _ = sender.send(());
    }));
    // While this is held GitHub takes requests and answers none.
    let silent = fixture.github.state.lock().unwrap();
    let issued = std::thread::scope(|scope| {
        let issuing = scope.spawn(|| {
            broker(&fixture).issue(&IssueRequest {
                credential: "shop-push".to_owned(),
                session: SESSION.to_owned(),
                holder: None,
                parent: None,
                delegation: None,
            })
        });
        asked.recv_timeout(Duration::from_secs(30)).unwrap();
        assert!(!issuing.is_finished(), "it waits for GitHub");
        let started = Instant::now();
        assert_eq!(fixture.read_web(SESSION).exit_code, 0);
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "{took:?}");
        drop(silent);
        issuing.join().unwrap()
    });
    let refusal = issued.unwrap_err();
    assert!(refusal.contains("the gate refuses"), "{refusal}");
    assert!(refusal.contains("it was revoked again"), "{refusal}");
    assert_eq!(fixture.github.state.lock().unwrap().tokens.len(), 1);
    assert_eq!(fixture.github.live_tokens(), 0);
}

// ----- Finishing what other sessions left -------------------------------------------------------

#[test]
fn a_later_session_finishes_what_an_ended_one_left_open() {
    let fixture = Fixture::new();
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    let notice = fixture.read_web(SESSION).stdout;
    assert!(
        notice.contains("later calls of any session on this machine retry for a moment")
            && notice.contains("`sanitaire broker verify` waits longer"),
        "{notice}"
    );
    fixture.hook(SESSION, "SessionEnd", &json!({ "reason": "exit" }));
    assert!(!verified(&fixture, &id));

    github_forgets(&fixture);
    std::thread::sleep(Duration::from_millis(4100));
    fixture.start(LATER);
    let pending = || broker(&fixture).store().has_pending(SESSION);
    call_until(&fixture, LATER, || verified(&fixture, &id) && !pending());
    assert!(verified(&fixture, &id), "{}", grant(&fixture, &id));
    assert_eq!(receipts(&fixture), 1);
    // Whichever call did it, nothing is left for another.
    assert!(!pending());
}

/// Its name says whose it is, so the work it stood for is done, and it is written again.
#[test]
fn a_damaged_note_of_pending_work_is_named_and_the_work_done() {
    let fixture = Fixture::new();
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web(SESSION);
    github_forgets(&fixture);
    change(&fixture, &id, |grant| {
        grant["revocation"]["next_ms"] = json!(0);
    });
    fixture.start(LATER);
    let note = fixture.env.state.join("broker").join("pending");
    let note = note.join(SESSION);
    let names_it = |said: &str| message(said).contains(note.to_str().unwrap());
    std::fs::write(&note, "{").unwrap();
    let said = call(&fixture, LATER);
    assert!(names_it(&said), "{said}");
    call_until(&fixture, LATER, || {
        verified(&fixture, &id) && !note.exists()
    });
    assert!(verified(&fixture, &id), "{}", grant(&fixture, &id));
    assert!(!note.exists());
    let said = call(&fixture, LATER);
    assert!(!names_it(&said), "{said}");
}

#[test]
fn another_sessions_unreadable_grant_is_named_once() {
    let fixture = Fixture::new();
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web(SESSION);
    let broker = broker(&fixture);
    // One session that finds the file damaged when it starts, and one that already ran by then.
    let earlier = "c2a90e5d-3b71-4f68-9e04-5d6c7b8a9f10";
    fixture.start(earlier);
    call(&fixture, earlier);
    std::fs::write(grant_path(&fixture, &id), "{").unwrap();
    for session in [earlier, LATER] {
        let first = if session == LATER {
            // Even if nothing says any more that there is work to do.
            broker.store().set_pending(SESSION, None).unwrap();
            std::fs::remove_file(queue(&fixture, SESSION)).unwrap();
            let dir = fixture.env.store().session_dir(SESSION);
            std::fs::remove_file(dir.join("log.jsonl")).unwrap();
            let start = json!({ "source": "startup" });
            fixture.hook(session, "SessionStart", &start).stdout
        } else {
            broker.store().set_pending(SESSION, Some(0)).unwrap();
            call(&fixture, session)
        };
        assert!(first.contains(&id), "{first}");
        assert!(first.contains("may belong to any session"), "{first}");
        broker.store().set_pending(SESSION, Some(0)).unwrap();
        let second = call(&fixture, session);
        assert!(!second.contains(&id), "{second}");
    }
}

/// Without the list nothing says which sessions have work.
#[test]
fn a_list_of_sessions_that_cannot_be_read_is_named() {
    for list in ["pending", "held"] {
        let fixture = Fixture::new();
        let broker = broker(&fixture);
        let path = fixture.env.state.join("broker").join(list);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "").unwrap();
        let path = path.to_str().unwrap();
        let reports = broker.cascade_all(Duration::from_secs(1));
        let mut errors = reports.iter().flat_map(|report| &report.errors);
        assert!(errors.any(|error| error.contains(path)), "{reports:?}");
        let start = json!({ "source": "startup" });
        let said = fixture.hook(SESSION, "SessionStart", &start).stdout;
        assert!(message(&said).contains(path), "{list}: {said}");
    }
}

/// What the guard keeps about the session is gone, its log is not.
#[test]
fn a_log_that_asks_for_a_revocation_counts_without_the_session_beside_it() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web_with(SESSION, &NoRevoker);
    std::fs::remove_file(queue(&fixture, SESSION)).unwrap();
    let dir = fixture.env.store().session_dir(SESSION);
    std::fs::remove_file(dir.join("session.json")).unwrap();
    let (open, errors) = broker(&fixture).still_open();
    assert_eq!((open.len(), errors.len()), (1, 0), "{open:?} {errors:?}");
}

/// That session is at work itself, and a clean one must not pay for it.
#[test]
fn a_session_whose_lock_is_taken_is_left_for_a_later_call() {
    let fixture = Fixture::new();
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web(SESSION);
    github_forgets(&fixture);
    fixture.start(LATER);
    change(&fixture, &id, |grant| {
        grant["revocation"]["next_ms"] = json!(0);
    });
    let broker = broker(&fixture);
    broker.store().set_pending(SESSION, Some(0)).unwrap();

    let held = fixture.env.store().lock(SESSION).unwrap();
    let started = Instant::now();
    call(&fixture, LATER);
    let took = started.elapsed();
    // Its own session's hooks would wait five.
    assert!(took < Duration::from_secs(4), "{took:?}");
    drop(held);
    assert!(!verified(&fixture, &id));
    call_until(&fixture, LATER, || verified(&fixture, &id));
    assert!(verified(&fixture, &id), "{}", grant(&fixture, &id));
}

/// A server that takes every connection and never answers, and how many it took.
fn black_hole() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let taken = Arc::new(AtomicUsize::new(0));
    let count = taken.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            count.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut sink = [0; 1024];
                while stream.read(&mut sink).is_ok_and(|read| read > 0) {}
            });
        }
    });
    (address, taken)
}

/// GitHub stops answering, for every credential issued until now.
fn github_goes_silent(fixture: &Fixture) -> Arc<AtomicUsize> {
    let (address, taken) = black_hole();
    let path = fixture.env.state.join("broker.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    std::fs::write(path, config.replace(&fixture.github.server.url, &address)).unwrap();
    // It is still the server that issued them, or the broker would not ask it at all.
    let grants = grant_path(fixture, "any").parent().unwrap().to_owned();
    for file in std::fs::read_dir(grants).unwrap() {
        let path = file.unwrap().path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            let text = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, text.replace(&fixture.github.server.url, &address)).unwrap();
        }
    }
    taken
}

/// Fifty calls over two sessions while the backend never answers. The waits are on disk, so the
/// two share them, and few calls pay for the silence.
#[test]
fn a_backend_that_never_answers_costs_few_calls_their_time() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    fixture.start(LATER);
    for _ in 0..2 {
        issue_to(&fixture, SESSION, "shop-push");
    }
    let taken = github_goes_silent(&fixture);

    let mut slow = 0;
    let mut longest = Duration::ZERO;
    let started = Instant::now();
    fixture.read_web(SESSION);
    for turn in 0..48 {
        let call_started = Instant::now();
        call(&fixture, if turn % 2 == 0 { LATER } else { SESSION });
        let took = call_started.elapsed();
        longest = longest.max(took);
        slow += usize::from(took > Duration::from_millis(900));
        std::thread::sleep(Duration::from_millis(100));
    }
    let total = started.elapsed() - Duration::from_millis(4800);
    let attempts = taken.load(Ordering::SeqCst);
    eprintln!(
        "50 calls: {attempts} attempts; the first took the budget, {slow} more waited, at most {longest:?}; {total:?} in all"
    );
    assert!(attempts >= 2, "it was tried again");
    assert!(attempts <= 10, "{attempts} attempts");
    // The budget is 3 s. A run may overshoot by its bookkeeping, not by another request.
    assert!(longest < Duration::from_secs(5), "{longest:?}");
    assert!(slow <= 8, "{slow} of 48 calls waited");
}

/// An expired credential is retried ever more rarely, up to an hour apart. That wait is not for one
/// that may still work, even when both sit at the same silent backend.
#[test]
fn an_expired_credentials_long_wait_does_not_hold_up_a_live_one() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let expired = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web_with(SESSION, &NoRevoker);
    fixture.github.state.lock().unwrap().probe_status = Some(500);
    broker(&fixture).cascade(SESSION, Duration::from_secs(2));
    change(&fixture, &expired, |grant| {
        grant["expires_ms"] = json!(now_ms() - 1000);
        grant["revocation"]["attempts"] = json!(30);
        grant["revocation"]["next_ms"] = json!(0);
    });
    fixture.github.state.lock().unwrap().probe_status = None;
    // Another credential of the session, requested too but never tried.
    ops::release(&fixture.env, SESSION).unwrap();
    let live = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web_with(SESSION, &NoRevoker);
    // Not due yet, however slow this machine is, so the expired one goes first.
    change(&fixture, &live, |grant| {
        grant["revocation"] =
            json!({ "requested_ms": now_ms(), "order": 9, "retry_ms": now_ms() + 30_000 });
    });
    github_goes_silent(&fixture);
    broker(&fixture).cascade_in(&GuardSession::new(&fixture.env, SESSION), BUDGET);
    let wait = |id: &str, field: &str| {
        grant(&fixture, id)["revocation"][field]
            .as_u64()
            .unwrap()
            .saturating_sub(now_ms())
    };
    assert!(wait(&expired, "next_ms") > 30 * 60_000);
    assert!(
        wait(&live, "retry_ms") <= 60_000,
        "{}",
        grant(&fixture, &live)
    );
}

/// Many sessions left work at a backend that no longer answers. They cost one shared wait.
#[test]
fn many_sessions_waiting_on_a_silent_backend_share_one_wait() {
    let fixture = Fixture::new();
    for index in 0..12 {
        let session = format!("00000000-0000-4000-8000-0000000000{index:02}");
        fixture.start(&session);
        issue_to(&fixture, &session, "shop-push");
        fixture.read_web_with(&session, &NoRevoker);
    }
    let taken = github_goes_silent(&fixture);
    fixture.start(LATER);
    let mut slow = 0;
    for _ in 0..30 {
        let started = Instant::now();
        call(&fixture, LATER);
        slow += usize::from(started.elapsed() > Duration::from_millis(900));
        std::thread::sleep(Duration::from_millis(100));
    }
    let attempts = taken.load(Ordering::SeqCst);
    eprintln!("30 calls, 12 sessions: {attempts} attempts, {slow} slow");
    assert!(attempts >= 2, "it was tried again");
    assert!(slow <= 6, "{slow} of 30 calls waited");
}

/// The healthy backend's session is done, so there is a reason to go on at the next call.
#[test]
fn a_call_that_ran_out_of_time_but_got_somewhere_makes_nobody_wait() {
    within_three_tries(|| {
        let fixture = Fixture::new();
        let other = "c2a90e5d-3b71-4f68-9e04-5d6c7b8a9f10";
        for session in [SESSION, other, LATER] {
            fixture.start(session);
        }
        let healthy = issue_to(&fixture, SESSION, "reports");
        fixture.read_web_with(SESSION, &NoRevoker);
        issue_to(&fixture, other, "shop-push");
        fixture.read_web_with(other, &NoRevoker);
        github_goes_silent(&fixture);
        let broker = broker(&fixture);
        broker.store().set_pending(SESSION, Some(0)).unwrap();
        broker.store().set_pending(other, Some(1)).unwrap();
        let started = Instant::now();
        call(&fixture, LATER);
        assert!(started.elapsed() > Duration::from_millis(900), "ran out");
        if !verified(&fixture, &healthy) {
            return Err("not even the healthy one was done in that second".to_owned());
        }
        assert_eq!(broker.store().others_wait(), None);
        Ok(())
    });
}

/// No wait is ever longer than an hour, or a minute while the credential is valid. One that is was
/// written while the clock was wrong, and must not hold a revocation back.
#[test]
fn a_wait_written_by_a_wrong_clock_does_not_hold_a_revocation_back() {
    // The clock was 20 hours ahead, or half an hour.
    for ahead in [20 * HOUR, HOUR / 2] {
        let fixture = Fixture::new();
        fixture.start(LATER);
        fixture.start(SESSION);
        let id = issue_to(&fixture, SESSION, "shop-push");
        fixture.read_web_with(SESSION, &NoRevoker);
        github_goes_silent(&fixture);
        call(&fixture, SESSION);
        // Back at the working server, and what that failed try wrote, with the clock ahead.
        let grant_file = std::fs::read_to_string(grant_path(&fixture, &id)).unwrap();
        let mut failed: Value = serde_json::from_str(&grant_file).unwrap();
        let silent = failed["issuer"].as_str().unwrap().to_owned();
        for path in [
            fixture.env.state.join("broker.toml"),
            grant_path(&fixture, &id),
        ] {
            let text = std::fs::read_to_string(&path).unwrap();
            std::fs::write(path, text.replace(&silent, &fixture.github.server.url)).unwrap();
        }
        let then = now_ms() + ahead;
        failed = grant(&fixture, &id);
        assert_eq!(failed["revocation"]["tries"], 1, "{failed}");
        change(&fixture, &id, |grant| {
            grant["revocation"]["retry_ms"] = json!(then + 250);
            grant["revocation"]["next_ms"] = json!(then + 250);
        });
        let state = fixture.env.state.join("broker");
        let mut note = json!({ "session": SESSION, "next_ms": then + 250 });
        if ahead < HOUR {
            // An expired credential's wait can be that long, but this one began in the future.
            note["at_ms"] = json!(then);
        }
        std::fs::write(state.join("pending").join(SESSION), note.to_string()).unwrap();
        std::fs::write(
            state.join("others-wait"),
            json!([1, then + 250]).to_string(),
        )
        .unwrap();
        call_until(&fixture, LATER, || verified(&fixture, &id));
        assert!(verified(&fixture, &id), "{ahead}: {}", grant(&fixture, &id));
    }
}

/// An expired credential harms nobody any more, so one that still works goes first.
#[test]
fn what_still_works_is_revoked_before_what_has_expired() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let expired = issue_to(&fixture, SESSION, "shop-push");
    issue_to(&fixture, SESSION, "reports");
    fixture.read_web_with(SESSION, &NoRevoker);
    change(&fixture, &expired, |grant| {
        grant["expires_ms"] = json!(now_ms() - 1000);
    });
    // Every request to GitHub takes the whole budget.
    github_goes_silent(&fixture);
    let report = broker(&fixture).cascade(SESSION, BUDGET);
    assert_eq!(fixture.bao.live_tokens(), 0, "{report:?}");
}

#[test]
fn replacing_a_credential_revokes_the_old_one_without_a_receipt() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let old = issue_to(&fixture, SESSION, "shop-push");
    let new = issue_to(&fixture, SESSION, "shop-push");
    let reports = broker(&fixture)
        .retire(std::slice::from_ref(&old), BUDGET)
        .unwrap();
    assert_eq!(reports[0].verified.len(), 1, "{reports:?}");
    assert!(verified(&fixture, &old));
    assert_eq!(fixture.github.live_tokens(), 1);
    assert_eq!(receipts(&fixture), 0, "housekeeping, not an incident");

    // A real incident later has its receipt.
    fixture.read_web(SESSION);
    assert!(verified(&fixture, &new));
    assert_eq!(receipts(&fixture), 1);
}

/// Not a check but a measurement, for ADR-0024: what a call costs with 200 old sessions, each of
/// which held a credential. Run with `--ignored --nocapture`.
#[test]
#[ignore = "a measurement"]
fn cost_with_200_old_sessions() {
    let fixture = Fixture::new();
    let time = |what: &str, session: &str| {
        let mut taken: Vec<Duration> = (0..20)
            .map(|_| {
                let started = Instant::now();
                std::hint::black_box(sanitaire_guard::Revoker::revoke(
                    &BrokerRevoker,
                    &fixture.env,
                    session,
                ));
                started.elapsed()
            })
            .collect();
        eprintln!("{what}: first {:?}", taken[0]);
        taken.sort();
        eprintln!("{what}: median {:?}", taken[10]);
    };
    fixture.start(SESSION);
    time("no other session", SESSION);
    for index in 0..200 {
        let session = format!("00000000-0000-4000-8000-000000000{index:03}");
        fixture.start(&session);
        issue_to(&fixture, &session, "shop-push");
        for _ in 0..10 {
            fixture.hook_with(&session, "Stop", &json!({}), &NoRevoker);
        }
    }
    let log = ops::log(&fixture.env, "00000000-0000-4000-8000-000000000000").unwrap();
    eprintln!("each old log has {} entries", log.len());
    fixture.start(LATER);
    let mut looks: Vec<Duration> = (0..20)
        .map(|_| {
            let looked = fixture.env.store().session_dir(LATER).join("broker-looked");
            std::fs::remove_file(looked).unwrap();
            let started = Instant::now();
            sanitaire_guard::Revoker::revoke(&BrokerRevoker, &fixture.env, LATER);
            started.elapsed()
        })
        .collect();
    looks.sort();
    eprintln!(
        "the once-a-session look at 200 logs: least {:?}, median {:?}",
        looks[0], looks[10]
    );
    time("200 old sessions", LATER);
    // What `broker verify` reads, twice a run.
    let verify = |what: &str| {
        let started = Instant::now();
        let open = broker(&fixture).still_open().0.len();
        eprintln!(
            "reading 200 logs, {what}: {:?}, {open} open",
            started.elapsed()
        );
    };
    verify("none with a request");
    for index in 0..200 {
        let session = format!("00000000-0000-4000-8000-000000000{index:03}");
        fixture.read_web_with(&session, &NoRevoker);
        std::fs::remove_file(queue(&fixture, &session)).unwrap();
    }
    verify("each with a request");
    issue_to(&fixture, LATER, "shop-push");
    time("200 old sessions, holding a credential itself", LATER);
}

/// What the launcher replaced, or gave back as it left, can wait while the session is clean. What a
/// fence or a person asked for cannot, not even once the session is clean again.
#[test]
fn a_clean_session_spends_a_second_at_most_on_what_was_replaced_or_given_back() {
    const REPLACED: &str = "sanitaire-broker (replaced)";
    for (case, whole) in [
        ("replaced", false),
        ("given back", false),
        ("replaced, and a person's is not due", false),
        ("a person asked", true),
        ("released", true),
        ("exposing", true),
        ("exposed", true),
    ] {
        within_three_tries(|| {
            let fixture = Fixture::new();
            // More than the four seconds after which one request is given up.
            let config = fixture.env.state.join("broker.toml");
            let text = std::fs::read_to_string(&config).unwrap();
            let longer = text.replace("budget = \"3s\"", "budget = \"5s\"");
            assert_ne!(longer, text);
            std::fs::write(&config, longer).unwrap();
            fixture.start(SESSION);
            let id = issue_to(&fixture, SESSION, "shop-push");
            let ask = |id: &str, who: &str| {
                let node = grant(&fixture, id)["node"].as_str().unwrap().to_owned();
                ops::revoke_credentials(&fixture.env, SESSION, &[node], who).unwrap();
            };
            match case {
                "replaced" => ask(&id, REPLACED),
                "given back" => ask(&id, "sanitaire-broker (withdrawn)"),
                "a person asked" => ask(&id, "sanitaire-broker"),
                "exposed" => {
                    fixture.read_web_with(SESSION, &NoRevoker);
                }
                "released" => {
                    fixture.read_web_with(SESSION, &NoRevoker);
                    ops::release(&fixture.env, SESSION).unwrap();
                }
                "exposing" => {}
                _ => {
                    let other = issue_to(&fixture, SESSION, "shop-push");
                    ask(&id, REPLACED);
                    ask(&other, "sanitaire-broker");
                    let later = now_ms() + 50_000;
                    change(&fixture, &other, |grant| {
                        grant["revocation"] =
                            json!({ "requested_ms": 1, "order": 1, "tries": 9, "retry_ms": later });
                    });
                }
            }
            github_goes_silent(&fixture);
            let started = Instant::now();
            if case == "exposing" {
                fixture.read_web(SESSION);
            } else {
                call(&fixture, SESSION);
            }
            let took = started.elapsed();
            assert!(took > Duration::from_millis(800), "{case}: {took:?}");
            if (took > Duration::from_millis(3500)) == whole {
                Ok(())
            } else {
                Err(format!("{case}: {took:?}"))
            }
        });
    }
}

/// Nothing can be added to that session's log any more, so the broker's record has the last word.
#[test]
fn a_revocation_ends_without_the_session_beside_its_log() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web_with(SESSION, &NoRevoker);
    let dir = fixture.env.store().session_dir(SESSION);
    let (state, hidden) = (dir.join("session.json"), dir.join("hidden"));
    std::fs::rename(&state, &hidden).unwrap();
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    let broker = broker(&fixture);
    let _ = broker.cascade_all(Duration::from_millis(500));
    assert_eq!(broker.still_open().0.len(), 1, "it still works");

    github_forgets(&fixture);
    let reports = broker.cascade_all(Duration::from_secs(3));
    assert!(verified(&fixture, &id), "{reports:?}");
    assert!(
        reports.iter().all(|report| report.errors.is_empty()),
        "{reports:?}"
    );
    let (open, errors) = broker.still_open();
    assert!(open.is_empty() && errors.is_empty(), "{open:?} {errors:?}");
    assert!(broker.cascade_all(Duration::from_secs(1)).is_empty());
    assert_eq!(broker.store().pending().0, [], "no hook looks again");

    // It was only moved: the proof still gets into the log, and a receipt is written.
    std::fs::rename(&hidden, &state).unwrap();
    assert_eq!(broker.still_open().0.len(), 1);
    let reports = broker.cascade_all(Duration::from_secs(1));
    assert_eq!(reports[0].receipts.len(), 1, "{reports:?}");
    assert!(broker.still_open().0.is_empty());
}

#[test]
fn a_hook_escapes_what_a_server_says() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue_to(&fixture, SESSION, "shop-push");
    let hostile = "\u{1b}[2Jgone\u{202e}";
    fixture.github.state.lock().unwrap().intercepted = Some((502, json!({ "message": hostile })));
    let said = message(&fixture.read_web(SESSION).stdout);
    assert!(said.contains("\\u{1b}[2Jgone\\u{202e}"), "{said:?}");
    assert!(!said.contains(['\u{1b}', '\u{202e}']), "{said:?}");
}

/// What the guard keeps about a session can be lost in part or as a whole. Its credentials work on.
#[test]
fn a_person_can_revoke_a_credential_whose_sessions_log_cannot_take_the_request() {
    for lost in ["session.json", "directory", "damaged"] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let broker = broker(&fixture);
        let parent = issue_to(&fixture, SESSION, "shop-push");
        let child = broker
            .issue(&IssueRequest {
                credential: "shop-read".to_owned(),
                session: SESSION.to_owned(),
                holder: None,
                parent: Some(parent.clone()),
                delegation: None,
            })
            .unwrap()
            .grant
            .id;
        let other = issue_to(&fixture, SESSION, "shop-push");
        let dir = fixture.env.store().session_dir(SESSION);
        match lost {
            "session.json" => std::fs::remove_file(dir.join("session.json")).unwrap(),
            "directory" => std::fs::remove_dir_all(&dir).unwrap(),
            _ => std::fs::write(dir.join("session.json"), "{").unwrap(),
        }
        let asked = std::slice::from_ref(&parent);
        let reports = broker.revoke(asked, Duration::from_secs(5)).unwrap();
        for id in [&parent, &child] {
            assert!(verified(&fixture, id), "{lost}: {reports:?}");
        }
        assert_eq!(fixture.github.live_tokens(), 1, "{lost}: what nobody named");
        assert!(grant(&fixture, &other)["revocation"].is_null(), "{lost}");
        let order = |id: &str| grant(&fixture, id)["revocation"]["order"].as_u64();
        assert!(order(&parent) < order(&child), "{lost}: parents first");
        // A damaged file is still to be repaired, so it is named.
        let fine = reports.iter().all(|report| report.errors.is_empty());
        assert_eq!(fine, lost != "damaged", "{lost}: {reports:?}");
        assert!(broker.still_open().0.is_empty(), "{lost}");
        if fine {
            assert!(broker.cascade_all(Duration::from_secs(2)).is_empty());
            assert_eq!(
                broker.store().pending().0,
                [],
                "{lost}: no hook looks again"
            );
        }
    }
}

/// The request is only in the broker's record, so that must be enough for whoever retries.
#[test]
fn a_request_the_log_could_not_take_is_retried_until_a_probe_shows_it_dead() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    fixture.start(LATER);
    let id = issue_to(&fixture, SESSION, "shop-push");
    let dir = fixture.env.store().session_dir(SESSION);
    std::fs::remove_file(dir.join("session.json")).unwrap();
    fixture.github.state.lock().unwrap().fail_revokes = usize::MAX;
    let broker = broker(&fixture);
    let asked = std::slice::from_ref(&id);
    let _ = broker.revoke(asked, Duration::from_secs(2)).unwrap();
    assert_eq!(broker.still_open().0.len(), 1);
    // The note that says so can be lost too.
    broker.store().set_pending(SESSION, None).unwrap();
    assert!(!broker.cascade_all(Duration::from_secs(2)).is_empty());
    assert_eq!(broker.still_open().0.len(), 1);
    fixture.github.state.lock().unwrap().fail_revokes = 0;
    call_until(&fixture, LATER, || verified(&fixture, &id));
    assert!(broker.still_open().0.is_empty());
}

/// The file was only moved, or a hook of the session wrote it anew. A later fence asks for every credential the log names, and then the log
/// has to get the outcome.
#[test]
fn a_fence_that_asks_again_gets_the_outcome_into_the_log() {
    for moved in [true, false] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let id = issue_to(&fixture, SESSION, "shop-push");
        let dir = fixture.env.store().session_dir(SESSION);
        let (state, hidden) = (dir.join("session.json"), dir.join("hidden"));
        std::fs::rename(&state, &hidden).unwrap();
        let broker = broker(&fixture);
        broker.revoke(&[id], Duration::from_secs(3)).unwrap();
        if moved {
            std::fs::rename(&hidden, &state).unwrap();
            assert!(broker.standing(SESSION).unwrap().is_empty());
        }
        assert!(broker.still_open().0.is_empty(), "moved: {moved}");
        call_until(&fixture, SESSION, || {
            fixture.read_web(SESSION);
            receipts(&fixture) == 1
        });
        let standing = broker.standing(SESSION).unwrap();
        assert_eq!(standing.len(), 1, "moved: {moved}");
        assert_eq!(standing[0].outcome, receipt::Outcome::ProvenDead);
    }
}

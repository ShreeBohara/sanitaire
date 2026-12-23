//! Every requested revocation is finished: a request that never reached the queue, one the broker
//! could not carry out yet, and one whose session has ended (ADR-0024).

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod support;

use std::{
    cell::{Cell, RefCell},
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
use sanitaire_kernel::evidence;
use sanitaire_schema::{DelegationFacts, EventBody, LogEntry, Sensitivity};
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

fn derive_from(fixture: &Fixture, parent: &str) -> String {
    let issued = broker(fixture).issue(&IssueRequest {
        credential: "shop-read".to_owned(),
        session: SESSION.to_owned(),
        holder: None,
        parent: Some(parent.to_owned()),
        delegation: None,
    });
    issued.unwrap().grant.id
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

/// A session in which something happens after the broker saved a grant or a request and before the
/// log has it.
struct Meanwhile<'a>(GuardSession<'a>, &'a dyn Fn());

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

struct Recording<'a>(Box<dyn Issuing + 'a>, &'a dyn Fn());

impl Issuing for Recording<'_> {
    fn holder(&self) -> &str {
        self.0.holder()
    }
    fn delegation(&self) -> Option<&DelegationFacts> {
        self.0.delegation()
    }
    fn record(self: Box<Self>, journal: Value) -> Result<String, String> {
        (self.1)();
        self.0.record(journal)
    }
}

impl Ledger for Meanwhile<'_> {
    fn id(&self) -> &str {
        self.0.id()
    }
    fn begin_issue(&self, issue: &Issue) -> Result<Box<dyn Issuing + '_>, String> {
        Ok(Box::new(Recording(self.0.begin_issue(issue)?, self.1)))
    }
    fn revoke_credentials(&self, ids: &[String], backend: &str) -> Result<Vec<String>, String> {
        (self.1)();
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

/// Not a check but a measurement, for ADR-0024: what the broker adds to a hook of a session that
/// holds a credential next to an exposed subagent. Run with `--release --ignored --nocapture`.
#[test]
#[ignore = "a measurement"]
fn cost_with_3000_old_credentials_and_a_long_log() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    fixture.start(LATER);
    let old = issue_to(&fixture, LATER, "shop-push");
    let mine = issue_to(&fixture, SESSION, "shop-push");
    let time = |what: &str| {
        let mut taken: Vec<Duration> = (0..101)
            .map(|_| {
                let started = Instant::now();
                sanitaire_guard::Revoker::revoke(&BrokerRevoker, &fixture.env, SESSION);
                started.elapsed()
            })
            .collect();
        let first = taken[0];
        taken.sort();
        let entries = ops::log(&fixture.env, SESSION).unwrap().len();
        eprintln!(
            "{what}, {entries} entries: first {first:?}, median {:?}, 95 of 100 within {:?}",
            taken[50], taken[95]
        );
    };
    time("nobody exposed");
    a_subagent_reads_the_web(&fixture, "a1");
    time("a subagent exposed");
    let mut copy = grant(&fixture, &old);
    for number in 0..3000 {
        let id = format!("g-{number:016x}");
        copy["id"] = json!(id);
        copy["node"] = json!(format!("credential:shop-push/{id}"));
        copy["expires_ms"] = json!(now_ms() - 100 * HOUR);
        copy["sealed"] = Value::Null;
        std::fs::write(grant_path(&fixture, &id), copy.to_string()).unwrap();
    }
    time("and 3,000 credentials of another session on file");
    for number in 0.. {
        if number % 50 == 0 && ops::log(&fixture.env, SESSION).unwrap().len() >= 1000 {
            break;
        }
        let write = json!({
            "agent_id": "a1",
            "tool_name": "Write",
            "tool_input": { "file_path": format!("{}/{number}.md", fixture.project), "content": "x" },
            "tool_use_id": format!("t-{number}"),
        });
        fixture.hook_with(SESSION, "PreToolUse", &write, &NoRevoker);
        let mut written = write;
        written["tool_response"] = json!({ "result": "ok" });
        fixture.hook_with(SESSION, "PostToolUse", &written, &NoRevoker);
        assert!(number < 2000, "the log does not grow");
    }
    time("and a long log");
    let dir = fixture.env.state.join("broker/whole");
    let _ = std::fs::remove_dir_all(dir);
    time("read once more");
    assert!(!verified(&fixture, &mine));
    assert_eq!(unasked(&fixture), [false, false]);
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
        // A folder on Windows takes new files even if it is marked as read-only.
        #[cfg(unix)]
        ("a person asked, and no wait can be saved", false),
        ("a person asked after a launcher that was stopped", true),
        ("a person who was stopped asked before the launcher", true),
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
                "a person asked" | "a person asked, and no wait can be saved" => {
                    ask(&id, "sanitaire-broker");
                }
                "a person asked after a launcher that was stopped" => {
                    stopped(&fixture, &id, "sanitaire-broker (withdrawn)");
                    ask(&id, "sanitaire-broker");
                }
                "a person who was stopped asked before the launcher" => {
                    stopped(&fixture, &id, "sanitaire-broker");
                    ask(&id, REPLACED);
                }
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
            #[cfg(unix)]
            let folders = |mode| {
                use std::os::unix::fs::PermissionsExt as _;
                if case.ends_with("no wait can be saved") {
                    for entry in std::fs::read_dir(fixture.env.state.join("broker")).unwrap() {
                        let path = entry.unwrap().path();
                        if path.is_dir() {
                            let mode = std::fs::Permissions::from_mode(mode);
                            std::fs::set_permissions(path, mode).unwrap();
                        }
                    }
                }
            };
            #[cfg(unix)]
            folders(0o555);
            let started = Instant::now();
            if case == "exposing" {
                fixture.read_web(SESSION);
            } else {
                call(&fixture, SESSION);
            }
            let took = started.elapsed();
            #[cfg(unix)]
            folders(0o755);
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
        let child = derive_from(&fixture, &parent);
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

/// The log has only the later request then. The credential may have been working since the first.
#[test]
fn a_receipt_counts_from_the_first_request_if_whoever_made_it_was_stopped_or_waited() {
    for case in ["stopped", "stopped, and its launcher left", "waited"] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let parent = issue_to(&fixture, SESSION, "shop-push");
        let child = derive_from(&fixture, &parent);
        let asked = [parent.clone()];
        let broker = broker(&fixture);
        let five = Duration::from_secs(5);
        if case == "waited" {
            let held = fixture.env.store().lock(SESSION).unwrap();
            std::thread::scope(|scope| {
                let asking = scope.spawn(|| broker.revoke(&asked, five).unwrap());
                while !noted(&fixture, &parent) || !noted(&fixture, &child) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                std::thread::sleep(Duration::from_millis(1500));
                drop(held);
                asking.join().unwrap();
            });
        } else {
            stopped(&fixture, &parent, "sanitaire-broker");
            std::thread::sleep(Duration::from_millis(1500));
            if case == "stopped" {
                broker.revoke(&asked, five).unwrap();
            } else {
                broker.withdraw(&asked, five).unwrap();
            }
        }
        assert!(broker.operator_revoked(SESSION, &asked).unwrap(), "{case}");
        let standing = broker.standing(SESSION).unwrap();
        assert_eq!(standing.len(), 2, "{case}");
        for one in &standing {
            assert_eq!(one.outcome, receipt::Outcome::ProvenDead, "{case}");
            assert!(one.window_ms >= Some(1500), "{case}: {one:?}");
        }
        for id in [&parent, &child] {
            assert!(!noted(&fixture, id), "{case}: the note has done its work");
        }
        assert!(broker.still_open().0.is_empty(), "{case}");
        assert_eq!(broker.store().pending().0, [], "{case}");
    }
}

/// The log has the first request then, and it alone says when that was.
#[test]
fn a_later_request_changes_nothing_about_the_time() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let parent = issue_to(&fixture, SESSION, "shop-push");
    let child = derive_from(&fixture, &parent);
    fixture.read_web_with(SESSION, &NoRevoker);
    let broker = broker(&fixture);
    let held = fixture.env.store().lock(SESSION).unwrap();
    std::thread::scope(|scope| {
        let asked = [parent.clone()];
        let broker = &broker;
        let asking = scope.spawn(move || broker.revoke(&asked, Duration::from_secs(5)).unwrap());
        while !noted(&fixture, &parent) || !noted(&fixture, &child) {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_secs(1));
        drop(held);
        asking.join().unwrap();
    });
    let standing = broker.standing(SESSION).unwrap();
    assert_eq!(standing.len(), 2);
    for one in &standing {
        assert_eq!(one.asked_ms, None, "{one:?}");
        assert!(one.window_ms >= Some(1000), "{one:?}");
    }
}

/// Between the two requests nothing measured the time.
#[test]
fn a_first_request_from_before_the_clock_was_set_back_gives_no_duration() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    stopped(&fixture, &id, "sanitaire-broker");
    let note = fixture.env.state.join("broker/asked").join(&id);
    let ahead = json!(["sanitaire-broker", now_ms() + 60_000, 0]);
    std::fs::write(note, ahead.to_string()).unwrap();
    let broker = broker(&fixture);
    broker.revoke(&[id], Duration::from_secs(5)).unwrap();
    let standing = broker.standing(SESSION).unwrap();
    assert_eq!(standing.len(), 1);
    assert_eq!(standing[0].outcome, receipt::Outcome::ProvenDead);
    assert_eq!(standing[0].window_ms, None, "{:?}", standing[0]);
}

/// Nor does one that the log took before the clock was set back, if the broker has not seen it yet.
#[test]
fn a_request_in_the_log_from_before_the_clock_was_set_back_gives_no_duration() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    let broker = broker(&fixture);
    let node = broker.store().grant(&id).unwrap().unwrap().node;
    ops::revoke_credentials(&fixture.env, SESSION, &[node], "a fence").unwrap();
    // Ten minutes ahead.
    let mut log = ops::log(&fixture.env, SESSION).unwrap();
    let last = log.last_mut().unwrap();
    last.event.hlc.wall_ms += 600_000;
    last.entry_hash = evidence::entry_hash(&last.prev_hash, &last.event).unwrap();
    let lines: Vec<String> = log
        .iter()
        .map(|entry| serde_json::to_string(entry).unwrap() + "\n")
        .collect();
    let dir = fixture.env.store().session_dir(SESSION);
    std::fs::write(dir.join("log.jsonl"), lines.concat()).unwrap();
    let asked = std::slice::from_ref(&id);
    broker.revoke(asked, Duration::from_secs(5)).unwrap();
    let known = broker.store().grant(&id).unwrap().unwrap();
    assert!(known.verified(), "{known:?}");
    assert_eq!(known.zombie_ms(), None, "`broker status` says so too");
    let standing = broker.standing(SESSION).unwrap();
    assert_eq!(standing[0].window_ms, None, "{:?}", standing[0]);
}

/// Most requests are in the log at once, and then a receipt has nothing to add. On a busy machine one
/// may have waited all the same, so only a quick call says anything.
#[test]
fn a_request_that_waited_for_nothing_has_one_time() {
    for _ in 0..3 {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let id = issue_to(&fixture, SESSION, "shop-push");
        let broker = broker(&fixture);
        let begun = Instant::now();
        broker.revoke(&[id], Duration::from_secs(5)).unwrap();
        let quick = begun.elapsed() < Duration::from_millis(100);
        let standing = broker.standing(SESSION).unwrap();
        assert_eq!(standing.len(), 1);
        if quick {
            assert_eq!(standing[0].asked_ms, None, "{:?}", standing[0]);
            return;
        }
    }
}

/// What a process leaves that asks to revoke a credential and is stopped before the log takes it.
fn stopped(fixture: &Fixture, id: &str, who: &str) {
    broker(fixture).note_request(SESSION, &[id], who).unwrap();
}

fn noted(fixture: &Fixture, id: &str) -> bool {
    fixture.env.state.join("broker/asked").join(id).exists()
}

/// The log gets a request that it could not take only once somebody asks again. The credential may
/// have been working since the first.
#[test]
fn a_receipt_counts_from_the_first_request_if_the_log_took_only_a_later_one() {
    for fenced in [false, true] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let broker = broker(&fixture);
        let parent = issue_to(&fixture, SESSION, "shop-push");
        let child = derive_from(&fixture, &parent);
        let state = fixture
            .env
            .store()
            .session_dir(SESSION)
            .join("session.json");
        let aside = state.with_extension("aside");
        std::fs::rename(&state, &aside).unwrap();
        fixture.github.state.lock().unwrap().fail_revokes = usize::MAX;
        let asked = std::slice::from_ref(&parent);
        let _ = broker.revoke(asked, Duration::from_millis(500)).unwrap();
        std::thread::sleep(Duration::from_secs(1));
        std::fs::rename(&aside, &state).unwrap();
        fixture.github.state.lock().unwrap().fail_revokes = 0;
        if fenced {
            // Before a hook puts the person's request into the log.
            fixture.read_web_with(SESSION, &NoRevoker);
        } else {
            let _ = broker.revoke(asked, Duration::from_secs(5)).unwrap();
        }
        call_until(&fixture, SESSION, || receipts(&fixture) == 1);
        let standing = broker.standing(SESSION).unwrap();
        assert_eq!(standing.len(), 2, "{fenced}");
        for id in [&parent, &child] {
            let known = broker.store().grant(id).unwrap().unwrap();
            let one = standing.iter().find(|one| one.credential == known.node);
            let one = one.unwrap();
            assert_eq!(one.outcome, receipt::Outcome::ProvenDead, "{fenced}");
            let first = known.revocation.as_ref().unwrap().requested_ms;
            assert_eq!(one.asked_ms, Some(first), "{fenced}");
            assert!(one.requested_ms >= first + 1000, "{fenced}: {one:?}");
            // `broker status` says the same, but for the time it took to write the log.
            assert!(one.window_ms >= known.zombie_ms(), "{fenced}: {one:?}");
            assert!(known.zombie_ms() >= Some(1000), "{fenced}: {known:?}");
        }
        let incidents = receipt::incidents(&ops::log(&fixture.env, SESSION).unwrap());
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].cause.is_some(), fenced, "who asked the log");
        for file in std::fs::read_dir(fixture.env.state.join("broker/receipts")).unwrap() {
            let bundle = receipt::read(&std::fs::read(file.unwrap().path()).unwrap()).unwrap();
            let key = bundle.checkpoint_key.clone();
            let verification = receipt::verify(&bundle, Some(&key));
            assert!(verification.problems.is_empty(), "{verification:?}");
        }
    }
}

/// Whoever asked was stopped between the notes for a credential and for what is derived from it.
#[test]
fn what_is_derived_from_a_credential_goes_with_it_even_if_only_that_one_was_noted() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let parent = issue_to(&fixture, SESSION, "shop-push");
    let child = derive_from(&fixture, &parent);
    let grandchild = derive_from(&fixture, &child);
    let other = issue_to(&fixture, SESSION, "shop-push");
    let broker = broker(&fixture);
    broker
        .store()
        .note_request(&parent, "sanitaire-broker", 1)
        .unwrap();
    fixture.start(LATER);
    call_until(&fixture, LATER, || verified(&fixture, &grandchild));
    for id in [&parent, &child, &grandchild] {
        assert!(verified(&fixture, id), "{}", grant(&fixture, id));
    }
    assert!(grant(&fixture, &other)["revocation"].is_null());
}

/// A hook reads only what its session's list names.
#[test]
fn a_list_of_credentials_that_was_lost_names_them_all_again() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let first = issue_to(&fixture, SESSION, "shop-push");
    let list = fixture.env.state.join("broker/issued").join(SESSION);
    std::fs::remove_file(&list).unwrap();
    let second = issue_to(&fixture, SESSION, "shop-push");
    let names = std::fs::read_to_string(&list).unwrap();
    assert!(names.contains(&first) && names.contains(&second), "{names}");
}

/// Another process may keep the session's lock for long. Waiting for it is part of the budget.
#[test]
fn a_hook_does_not_wait_for_a_taken_lock_beyond_its_budget() {
    for exposed in [true, false] {
        within_three_tries(|| {
            let fixture = Fixture::new();
            fixture.start(SESSION);
            let id = issue_to(&fixture, SESSION, "shop-push");
            if exposed {
                fixture.read_web_with(SESSION, &NoRevoker);
            } else {
                let node = grant(&fixture, &id)["node"].as_str().unwrap().to_owned();
                ops::revoke_credentials(&fixture.env, SESSION, &[node], "sanitaire-broker")
                    .unwrap();
            }
            let held = fixture.env.store().lock(SESSION).unwrap();
            let started = Instant::now();
            let _ = sanitaire_guard::Revoker::revoke(&BrokerRevoker, &fixture.env, SESSION);
            let took = started.elapsed();
            drop(held);
            // A second to see what there is to do, and the three seconds of the budget.
            if took < Duration::from_secs(5) {
                Ok(())
            } else {
                Err(format!("exposed {exposed}: {took:?}"))
            }
        });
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

/// The fence can only ask for what the log names, so the broker goes by its own records too. A clean
/// session keeps its credential.
#[test]
fn an_exposed_session_keeps_no_credential_that_its_log_does_not_name() {
    for lost in ["log.jsonl", "both files", "directory"] {
        for resumed in [true, false] {
            let fixture = Fixture::new();
            fixture.start(SESSION);
            let id = issue_to(&fixture, SESSION, "shop-push");
            let dir = fixture.env.store().session_dir(SESSION);
            if lost == "directory" {
                std::fs::remove_dir_all(&dir).unwrap();
            } else {
                std::fs::remove_file(dir.join("log.jsonl")).unwrap();
            }
            if lost == "both files" {
                std::fs::remove_file(dir.join("session.json")).unwrap();
            }
            if resumed {
                fixture.start(SESSION);
                // Its id elsewhere in the new log does not make that name the credential.
                let named = json!({ "agent_id": id, "agent_type": "Explore" });
                fixture.hook(SESSION, "SubagentStart", &named);
                let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
                assert!(log.contains(&id), "{log}");
                fixture.read_file(SESSION, "README.md");
                assert_eq!(fixture.github.live_tokens(), 1, "{lost}: still clean");
            }
            let case = format!("{lost}, resumed: {resumed}");
            fixture.read_web(SESSION);
            call_until(&fixture, SESSION, || verified(&fixture, &id));
            assert_eq!(fixture.github.live_tokens(), 0, "{case}");
            assert!(broker(&fixture).still_open().0.is_empty(), "{case}");
        }
    }
}

/// Claude Code gives a launcher half a second to leave, and another process may hold the session's
/// lock for longer.
#[test]
fn a_request_is_on_record_before_it_waits_for_any_lock() {
    let fixture = Arc::new(Fixture::new());
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    let session = fixture.env.store().lock(SESSION).unwrap();
    let other = broker(&fixture).store().lock().unwrap();
    let asking = {
        let (fixture, id) = (fixture.clone(), id.clone());
        std::thread::spawn(move || {
            let _ = broker(&fixture).withdraw(&[id], Duration::from_secs(20));
        })
    };
    let begun = Instant::now();
    let asked = || {
        let known = broker(&fixture).store().grant(&id).unwrap().unwrap();
        known.revocation.is_some()
    };
    while !asked() {
        assert!(begun.elapsed() < Duration::from_secs(3), "not on record");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!asking.is_finished());
    assert_eq!(broker(&fixture).still_open().0.len(), 1);
    drop((session, other));
    asking.join().unwrap();
    assert!(verified(&fixture, &id));
    // The log took the request after all, so it has the proof as well.
    let standing = broker(&fixture).standing(SESSION).unwrap();
    assert_eq!(standing.len(), 1);
    assert_eq!(standing[0].outcome, receipt::Outcome::ProvenDead);
    let left = || std::fs::read_dir(fixture.env.state.join("broker/asked")).unwrap();
    assert_eq!(left().count(), 0, "the note has done its work");
}

/// The guard writes `session.json` after the log, so an exposure in it says what the log held.
#[test]
fn a_log_cut_back_to_before_an_exposure_does_not_hide_the_request() {
    for by_hook in [true, false] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let id = issue_to(&fixture, SESSION, "shop-push");
        // One derived from it goes with it, though its own holder stays clean.
        let subagent = json!({ "agent_id": "a1", "agent_type": "Explore" });
        fixture.hook(SESSION, "SubagentStart", &subagent);
        let derived = broker(&fixture)
            .issue(&IssueRequest {
                credential: "shop-read".to_owned(),
                session: SESSION.to_owned(),
                holder: Some(format!(
                    "{}/a1",
                    sanitaire_guard::engine::main_agent(SESSION)
                )),
                parent: Some(id.clone()),
                delegation: None,
            })
            .unwrap()
            .grant
            .id;
        let dir = fixture.env.store().session_dir(SESSION);
        let log = std::fs::read(dir.join("log.jsonl")).unwrap();
        fixture.read_web_with(SESSION, &NoRevoker);
        std::fs::write(dir.join("log.jsonl"), log).unwrap();
        std::fs::remove_file(dir.join("revocations.jsonl")).unwrap();
        let broker = broker(&fixture);
        let lost = |known: Vec<(_, bool)>| known.iter().map(|(_, lost)| *lost).collect::<Vec<_>>();
        assert_eq!(lost(broker.unasked(None)), [true, false]);
        // The guard goes by the log again, and takes the session for clean.
        fixture.hook_with(
            SESSION,
            "SessionStart",
            &json!({ "source": "resume" }),
            &NoRevoker,
        );
        assert_eq!(lost(broker.unasked(None)), [true, false]);
        if by_hook {
            fixture.read_file(SESSION, "README.md");
        } else {
            let _ = broker.cascade_all(Duration::from_secs(3));
        }
        for id in [&id, &derived] {
            assert!(verified(&fixture, id), "by hook: {by_hook}");
        }
        assert_eq!(broker.still_open().0, []);
        assert_eq!(broker.unasked(None).len(), 0);
    }
}

/// Only what the exposed agent held is lost, not what another one still uses.
#[test]
fn a_subagents_exposure_takes_nothing_from_a_clean_agent() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue_to(&fixture, SESSION, "shop-push");
    let subagent = json!({ "agent_id": "a1", "agent_type": "Explore" });
    fixture.hook(SESSION, "SubagentStart", &subagent);
    let mut read = json!({
        "agent_id": "a1",
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://forum.example.net/t/1", "prompt": "summarize" },
        "tool_use_id": "t-web",
    });
    fixture.hook(SESSION, "PreToolUse", &read);
    read["tool_response"] = json!({ "result": "ok" });
    fixture.hook(SESSION, "PostToolUse", &read);
    let fenced = sanitaire_guard::ops::fenced(&fixture.env, SESSION).unwrap();
    assert!(fenced.is_some_and(|why| why.contains("subagent")));
    let broker = broker(&fixture);
    let _ = broker.cascade_all(Duration::from_secs(1));
    assert_eq!(fixture.github.live_tokens(), 1);
    let unasked = broker.unasked(None);
    assert!(matches!(unasked.as_slice(), [(_, false)]), "{unasked:?}");
}

/// A subagent that reads a web page. Its session's main agent stays clean.
fn a_subagent_reads_the_web(fixture: &Fixture, agent: &str) {
    let subagent = json!({ "agent_id": agent, "agent_type": "Explore" });
    fixture.hook(SESSION, "SubagentStart", &subagent);
    let mut read = json!({
        "agent_id": agent,
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://forum.example.net/t/1", "prompt": "summarize" },
        "tool_use_id": "t-web",
    });
    fixture.hook(SESSION, "PreToolUse", &read);
    read["tool_response"] = json!({ "result": "ok" });
    fixture.hook(SESSION, "PostToolUse", &read);
    let fenced = ops::fenced(&fixture.env, SESSION).unwrap();
    assert!(fenced.is_some_and(|why| why.contains("subagent")));
}

fn request(credential: &str) -> CredentialRequest {
    CredentialRequest {
        credential: credential.to_owned(),
        holder: None,
        parent: None,
        delegation: None,
    }
}

/// Whether a request may be lost, of each credential that may still work without one.
fn unasked(fixture: &Fixture) -> Vec<bool> {
    let known = broker(fixture).unasked(None);
    known.iter().map(|(_, lost)| *lost).collect()
}

/// The broker has a grant on file before the log shows its issue. Whoever looks just then finds
/// nothing wrong.
#[test]
fn a_credential_that_is_being_issued_is_left_alone() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue_to(&fixture, SESSION, "shop-push");
    a_subagent_reads_the_web(&fixture, "a1");
    let look = || {
        fixture.read_file(SESSION, "README.md");
        assert_eq!(unasked(&fixture), [false, false]);
    };
    let session = Meanwhile(GuardSession::new(&fixture.env, SESSION), &look);
    broker(&fixture)
        .issue_in(&session, &request("shop-push"))
        .unwrap();
    fixture.read_file(SESSION, "README.md");
    assert_eq!(fixture.github.live_tokens(), 2);
    assert_eq!(unasked(&fixture), [false, false]);
    assert_eq!(broker(&fixture).still_open().0, []);
}

/// Nobody received it, and nothing was made for it.
#[test]
fn a_static_secret_that_was_refused_is_nobodys() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let exposed = || {
        fixture.read_web(SESSION);
    };
    let session = Meanwhile(GuardSession::new(&fixture.env, SESSION), &exposed);
    let refused = broker(&fixture).issue_in(&session, &request("manifest"));
    let why = refused.map(|_| ()).unwrap_err();
    fixture.read_file(SESSION, "README.md");
    assert!(unasked(&fixture).is_empty());
    let grants = broker(&fixture).store().read_grants().0;
    assert_eq!(grants.len(), 1, "{why}");
    assert!(grants[0].failed.is_some() && grants[0].revocation.is_none());
}

/// A log can be read while another process writes to it.
#[test]
fn a_session_in_use_is_not_taken_for_one_that_lost_its_log() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue_to(&fixture, SESSION, "shop-push");
    a_subagent_reads_the_web(&fixture, "a1");
    let held = fixture.env.store().lock(SESSION).unwrap();
    assert_eq!(unasked(&fixture), [false]);
    // Nor does the broker's part of a hook wait for it, though it looks at the log here.
    let begun = Instant::now();
    sanitaire_guard::Revoker::revoke(&BrokerRevoker, &fixture.env, SESSION);
    assert!(begun.elapsed() < Duration::from_secs(3));
    drop(held);
    assert_eq!(fixture.github.live_tokens(), 1);
}

/// A fence leaves a credential of low sensitivity alone, so no request for it is missing.
#[test]
fn an_exposed_session_keeps_a_credential_of_low_sensitivity() {
    let fixture = Fixture::with_extra(
        r#"
[credentials.shop-list]
backend = "github"
repositories = ["shop"]
permissions = { contents = "read" }
sensitivity = "low"
"#,
    );
    fixture.start(SESSION);
    let low = issue_to(&fixture, SESSION, "shop-list");
    let high = issue_to(&fixture, SESSION, "shop-push");
    fixture.read_web(SESSION);
    fixture.read_file(SESSION, "README.md");
    assert!(verified(&fixture, &high));
    assert_eq!(fixture.github.live_tokens(), 1);
    assert_eq!(unasked(&fixture), [false]);
    assert!(grant(&fixture, &low)["revocation"].is_null());
}

/// Requests the log could not take yet are noted in a folder. If it cannot be read, nobody has asked
/// for anything as far as the broker knows, and it says so.
#[test]
#[cfg(unix)]
fn a_folder_of_requests_that_cannot_be_read_is_named_and_revokes_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    for mode in [0o000, 0o444] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        fixture.start(LATER);
        let asked = issue_to(&fixture, SESSION, "shop-push");
        issue_to(&fixture, LATER, "shop-push");
        let store = broker(&fixture).store().clone();
        store
            .note_request(&asked, "sanitaire-broker (withdrawn)", 1)
            .unwrap();
        let folder = fixture.env.state.join("broker/asked");
        let allow = |mode| {
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        allow(mode);
        // A new session looks at what the others left open.
        let new = "00000000-0000-4000-8000-000000000001";
        let start = json!({ "source": "startup" });
        let said = fixture.hook(new, "SessionStart", &start).stdout;
        for session in [new, SESSION, LATER, new] {
            fixture.read_file(session, "README.md");
        }
        let live = fixture.github.live_tokens();
        let errors = broker(&fixture).still_open().1;
        // So that the folder can be cleared away if a check fails.
        allow(0o700);
        assert_eq!(live, 2, "{mode:o}");
        assert!(message(&said).contains("broker/asked"), "{mode:o}: {said}");
        assert!(
            errors.iter().any(|error| error.contains("asked")),
            "{mode:o}: {errors:?}"
        );
        // Whoever has it repaired gets what was asked for, and no more.
        let _ = broker(&fixture).cascade_all(BUDGET);
        assert!(verified(&fixture, &asked), "{mode:o}");
        assert_eq!(fixture.github.live_tokens(), 1, "{mode:o}");
    }
}

/// A hook reads a log again only if there is something new to find in it. A log that was lost and has
/// grown past its old length since is new.
#[test]
fn a_log_that_was_made_anew_is_read_again_however_long_it_is() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    a_subagent_reads_the_web(&fixture, "a1");
    fixture.read_file(SESSION, "README.md");
    assert_eq!(fixture.github.live_tokens(), 1);
    let log = fixture.env.store().session_dir(SESSION).join("log.jsonl");
    let length = || std::fs::metadata(&log).map_or(0, |log| log.len());
    let before = length();
    std::fs::remove_file(&log).unwrap();
    let resumed = json!({ "source": "resume" });
    fixture.hook_with(SESSION, "SessionStart", &resumed, &NoRevoker);
    for number in 0.. {
        if length() > before {
            break;
        }
        let subagent = json!({ "agent_id": format!("b{number}"), "agent_type": "Explore" });
        fixture.hook_with(SESSION, "SubagentStart", &subagent, &NoRevoker);
        assert!(number < 200, "{} of {before} bytes", length());
    }
    call_until(&fixture, SESSION, || verified(&fixture, &id));
    assert!(verified(&fixture, &id));
}

/// A credential that was issued since the last look, and then lost its place in the log.
#[test]
fn a_new_credential_is_looked_for_in_the_log() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let first = issue_to(&fixture, SESSION, "shop-push");
    a_subagent_reads_the_web(&fixture, "a1");
    fixture.read_file(SESSION, "README.md");
    let log = fixture.env.store().session_dir(SESSION).join("log.jsonl");
    let before = std::fs::read(&log).unwrap();
    let second = issue_to(&fixture, SESSION, "shop-push");
    std::fs::write(&log, before).unwrap();
    call_until(&fixture, SESSION, || verified(&fixture, &second));
    assert!(!verified(&fixture, &first));
    assert_eq!(fixture.github.live_tokens(), 1);
}

/// The main agent was exposed since the last look, and the log lost all that came of it.
#[test]
fn a_new_exposure_is_looked_for_in_the_log() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    a_subagent_reads_the_web(&fixture, "a1");
    fixture.read_file(SESSION, "README.md");
    assert_eq!(fixture.github.live_tokens(), 1);
    let log = fixture.env.store().session_dir(SESSION).join("log.jsonl");
    let before = std::fs::read(&log).unwrap();
    fixture.read_web_with(SESSION, &NoRevoker);
    std::fs::write(&log, before).unwrap();
    std::fs::remove_file(queue(&fixture, SESSION)).unwrap();
    call_until(&fixture, SESSION, || verified(&fixture, &id));
    assert!(verified(&fixture, &id));
}

/// The log that asked is gone, and a new one knows nothing of it. The broker's record says what
/// became of the credential, and the old log hears of it if it comes back.
#[test]
fn an_open_revocation_ends_after_its_log_was_lost_and_made_anew() {
    for lost in ["both files", "directory"] {
        for asked in [false, true] {
            let fixture = Fixture::new();
            fixture.start(SESSION);
            let id = issue_to(&fixture, SESSION, "shop-push");
            fixture.github.state.lock().unwrap().ignore_revoke = true;
            fixture.read_web(SESSION);
            let broker = broker(&fixture);
            assert_eq!(broker.still_open().0.len(), 1, "it still works");
            let dir = fixture.env.store().session_dir(SESSION);
            let aside = fixture.env.state.join("aside");
            if lost == "directory" {
                std::fs::rename(&dir, &aside).unwrap();
            } else {
                std::fs::create_dir(&aside).unwrap();
                for file in ["session.json", "log.jsonl"] {
                    std::fs::rename(dir.join(file), aside.join(file)).unwrap();
                }
            }
            fixture.start(SESSION);
            let _ = broker.cascade(SESSION, Duration::from_millis(500));
            let open = broker.still_open().0;
            assert_eq!(open.len(), 1, "{lost}: it still works: {open:#?}");

            github_forgets(&fixture);
            let reports = if asked {
                broker
                    .revoke(std::slice::from_ref(&id), Duration::from_secs(3))
                    .unwrap()
            } else {
                vec![broker.cascade(SESSION, Duration::from_secs(3))]
            };
            assert!(verified(&fixture, &id), "{lost}: {reports:?}");
            for report in reports
                .iter()
                .chain(&broker.cascade_all(Duration::from_secs(1)))
            {
                assert!(
                    report.pending.is_empty() && report.errors.is_empty(),
                    "{lost}: {report:?}"
                );
            }
            assert_eq!(broker.still_open().0, [], "{lost}");

            std::fs::remove_dir_all(&dir).unwrap();
            std::fs::rename(&aside, &dir).unwrap();
            let _ = broker.cascade_all(Duration::from_secs(3));
            let standing = broker.standing(SESSION).unwrap();
            assert_eq!(standing.len(), 1, "{lost}");
            assert_eq!(standing[0].outcome, receipt::Outcome::ProvenDead, "{lost}");
        }
    }
}

/// Whoever is to repair it needs to know which file it is.
#[test]
fn a_request_that_cannot_be_recorded_names_the_file() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    std::fs::remove_dir_all(fixture.env.store().session_dir(SESSION)).unwrap();
    // A file where the directory of the notes has to be.
    let asked = fixture.env.state.join("broker").join("asked");
    std::fs::write(&asked, "").unwrap();
    let reports = broker(&fixture)
        .revoke(&[id], Duration::from_secs(1))
        .unwrap();
    let errors = reports[0].errors.join("\n");
    assert!(errors.contains(&*asked.to_string_lossy()), "{errors}");
}

/// A process that is killed while it waits leaves only that.
#[test]
fn a_request_that_never_got_further_than_the_broker_is_carried_out() {
    for later in ["another session's hook", "verify", "the session's own hook"] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        fixture.start(LATER);
        let broker = broker(&fixture);
        let parent = issue_to(&fixture, SESSION, "shop-push");
        let child = derive_from(&fixture, &parent);
        broker
            .note_request(SESSION, &[&parent], "sanitaire-broker (withdrawn)")
            .unwrap();
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(broker.still_open().0.len(), 2, "{later}");
        let done = || verified(&fixture, &parent) && verified(&fixture, &child);
        if later == "verify" {
            let reports = broker.cascade_all(BUDGET);
            assert!(done(), "{reports:?}");
        } else {
            let whose = if later.starts_with("another") {
                LATER
            } else {
                SESSION
            };
            call_until(&fixture, whose, || done() && receipts(&fixture) == 1);
        }
        assert_eq!(fixture.github.live_tokens(), 0, "{later}");
        assert!(broker.still_open().0.is_empty(), "{later}");
        assert_eq!(broker.store().pending().0, [], "{later}");

        // The log is whole, so it has the request and the proof, and counts from when it was made.
        let standing = broker.standing(SESSION).unwrap();
        assert_eq!(standing.len(), 2, "{later}");
        for one in &standing {
            assert_eq!(one.outcome, receipt::Outcome::ProvenDead, "{later}");
            assert!(one.window_ms >= Some(1000), "{later}: {one:?}");
        }
        assert_eq!(receipts(&fixture), 1, "{later}");
        assert!(!broker.operator_revoked(SESSION, &[parent]).unwrap());
    }
}

/// Whoever asks is killed between two notes. Hooks of a session that has already looked for what
/// others left open look again only if a note of pending work says so.
#[cfg(unix)]
#[test]
fn a_request_cut_off_between_its_notes_is_found_by_every_session() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    fixture.start(LATER);
    let parent = issue_to(&fixture, SESSION, "shop-push");
    let child = derive_from(&fixture, &parent);
    call(&fixture, LATER);
    // Writing to a pipe waits for a reader, so the second note never gets written.
    let asked = fixture.env.state.join("broker/asked");
    std::fs::create_dir_all(&asked).unwrap();
    let pipe = asked.join(format!("{child}.tmp-{}", std::process::id()));
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| broker(&fixture).note_request(SESSION, &[&parent], "x"));
        let begun = Instant::now();
        while !noted(&fixture, &parent) && begun.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        call_until(&fixture, LATER, || verified(&fixture, &parent));
        let found = verified(&fixture, &parent) && verified(&fixture, &child);
        let waited = !asking.is_finished();
        // Let it end, without a note.
        let aside = asked.with_file_name("aside");
        std::fs::rename(&pipe, &aside).unwrap();
        drop(std::fs::read(&aside));
        let _ = asking.join().unwrap();
        assert!(waited, "it was not cut off");
        assert!(found, "no hook found it");
    });
}

/// The same for what the broker asks for itself because the log was lost: whenever a request is
/// noted, the note of pending work is there already.
#[cfg(unix)]
#[test]
fn a_request_for_a_lost_log_is_noted_only_once_every_session_would_find_it() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    std::fs::remove_dir_all(fixture.env.store().session_dir(SESSION)).unwrap();
    fixture.start(SESSION);
    fixture.read_web_with(SESSION, &NoRevoker);
    // Writing to a pipe waits for a reader, so the broker gets no further than that note.
    let pending = fixture.env.state.join("broker/pending");
    std::fs::create_dir_all(&pending).unwrap();
    let pipe = pending.join(format!("{SESSION}.tmp-{}", std::process::id()));
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| broker(&fixture).cascade(SESSION, BUDGET));
        let begun = Instant::now();
        while !noted(&fixture, &id) && begun.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let alone = noted(&fixture, &id);
        let waited = !asking.is_finished();
        let aside = pending.with_file_name("aside");
        std::fs::rename(&pipe, &aside).unwrap();
        drop(std::fs::read(&aside));
        let report = asking.join().unwrap();
        assert!(waited, "it was not held up: {report:?}");
        assert!(!alone, "only this session's hooks would find the request");
        assert!(verified(&fixture, &id), "{report:?}");
    });
}

/// Another process may hold the session's lock for long. Each look at the log would wait for it.
#[test]
fn a_person_waits_no_longer_than_needed_for_a_session_that_is_in_use() {
    within_three_tries(|| {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let id = issue_to(&fixture, SESSION, "shop-push");
        let _held = fixture.env.store().lock(SESSION).unwrap();
        let begun = Instant::now();
        let asked = std::slice::from_ref(&id);
        let reports = broker(&fixture).revoke(asked, Duration::from_secs(10));
        assert!(verified(&fixture, &id), "{reports:?}");
        let said = reports.unwrap()[0].errors.join("\n");
        assert!(said.contains("only the broker's record has it"), "{said}");
        // Five seconds to ask, and five to read the log once.
        let took = begun.elapsed();
        if took < Duration::from_secs(13) {
            Ok(())
        } else {
            Err(format!("{took:?}"))
        }
    });
}

/// Whoever holds the lock may let go of it after the request was refused, and before it is carried out.
#[test]
fn a_request_the_log_took_in_the_end_is_no_error() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    let held = fixture.env.store().lock(SESSION).unwrap();
    let reports = std::thread::scope(|scope| {
        // The request waits for five seconds, and so does the run that carries it out.
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(7500));
            drop(held);
        });
        let asked = std::slice::from_ref(&id);
        broker(&fixture).revoke(asked, Duration::from_secs(10))
    });
    let reports = reports.unwrap();
    assert!(verified(&fixture, &id), "{reports:?}");
    let standing = broker(&fixture).standing(SESSION).unwrap();
    assert_eq!(standing.len(), 1, "the log has it: {reports:?}");
    assert_eq!(standing[0].outcome, receipt::Outcome::ProvenDead);
    assert_eq!(receipts(&fixture), 1);
    assert_eq!(reports[0].errors, [""; 0]);
}

/// Another process may take the session's lock just after the log was read. A hook of any session
/// finishes such requests, and has only seconds itself.
#[test]
fn a_hook_waits_only_once_for_a_log_that_takes_no_request() {
    within_three_tries(|| {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        for asked_by in ["sanitaire-broker", "sanitaire-broker (withdrawn)"] {
            for _ in 0..2 {
                let id = issue_to(&fixture, SESSION, "shop-push");
                let noted = broker(&fixture).note_request(SESSION, &[&id], asked_by);
                noted.unwrap();
            }
        }
        let (held, asked) = (RefCell::new(None), Cell::new(0));
        let taken = || {
            asked.set(asked.get() + 1);
            held.borrow_mut()
                .get_or_insert_with(|| fixture.env.store().lock(SESSION).unwrap());
        };
        let budget = Duration::from_secs(1);
        let begun = Instant::now();
        let session = GuardSession::new(&fixture.env, SESSION).until(begun + budget);
        let report = broker(&fixture).cascade_in(&Meanwhile(session, &taken), budget);
        let took = begun.elapsed();
        assert_eq!(asked.get(), 1, "{report:?}");
        // The guard itself would wait for five seconds.
        if took < Duration::from_secs(4) {
            Ok(())
        } else {
            Err(format!("{took:?}"))
        }
    });
}

/// A new log knows nothing of what was issued before it. That does not keep the rest out of it.
#[test]
fn a_log_made_anew_takes_the_requests_it_can() {
    for old_first in [true, false] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let old = issue_to(&fixture, SESSION, "shop-push");
        std::fs::remove_dir_all(fixture.env.store().session_dir(SESSION)).unwrap();
        fixture.start(SESSION);
        let new = issue_to(&fixture, SESSION, "shop-push");
        let mut ids = [old, new.clone()];
        if !old_first {
            ids.reverse();
        }
        let broker = broker(&fixture);
        let reports = broker.revoke(&ids, Duration::from_secs(5)).unwrap();
        assert!(ids.iter().all(|id| verified(&fixture, id)), "{reports:?}");
        assert_eq!(reports[0].errors, [""; 0], "old first: {old_first}");
        let standing = broker.standing(SESSION).unwrap();
        assert_eq!(standing.len(), 1, "old first: {old_first}");
        assert!(standing[0].credential.ends_with(&new));
        assert_eq!(standing[0].outcome, receipt::Outcome::ProvenDead);
        assert_eq!(receipts(&fixture), 1, "old first: {old_first}");
        assert_eq!(broker.still_open().0, []);
    }
}

/// The log has the proof, but the last save of the broker's record failed.
#[test]
fn verify_finishes_a_record_that_could_not_be_saved() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    let broker = broker(&fixture);
    let asked = std::slice::from_ref(&id);
    broker.revoke(asked, Duration::from_secs(5)).unwrap();
    change(&fixture, &id, |grant| {
        grant["revocation"]["logged"] = json!(false);
    });
    assert_eq!(broker.still_open().0.len(), 1);
    let reports = broker.cascade_all(BUDGET);
    assert_eq!(broker.still_open().0, [], "{reports:?}");
    assert!(broker.cascade_all(BUDGET).is_empty());
    let standing = broker.standing(SESSION).unwrap();
    assert_eq!(standing.len(), 1);
    assert_eq!(standing[0].outcome, receipt::Outcome::ProvenDead);
    assert_eq!(receipts(&fixture), 1);
}

/// A full disk takes no new record, but lets go of the old one. That stays if the credential works.
#[test]
fn a_credential_refused_on_a_full_disk_leaves_no_record_once_it_is_dead() {
    for (credential, works) in [
        ("shop-push", false),
        ("shop-push", true),
        ("manifest", false),
    ] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        fixture.github.state.lock().unwrap().ignore_revoke = works;
        let grants = fixture.env.state.join("broker/grants");
        let full = || {
            for file in std::fs::read_dir(&grants).unwrap().flatten() {
                let temporary = format!("tmp-{}", std::process::id());
                std::fs::create_dir(file.path().with_extension(temporary)).unwrap();
            }
        };
        let session = FailsAfterRecording(GuardSession::new(&fixture.env, SESSION), Some(&full));
        let refused = broker(&fixture).issue_in(&session, &request(credential));
        let why = refused.map(|_| ()).unwrap_err();
        assert!(why.contains("could not be updated"), "{why}");
        assert_eq!(unasked(&fixture).len(), usize::from(works), "{why}");
        assert_eq!(fixture.github.live_tokens(), usize::from(works));
    }
}

/// The log may have taken the first entries of an issue before the disk was full. Then a request for
/// the parent names the credential as well, and the broker must still know it.
#[test]
fn a_refused_credential_that_the_log_names_keeps_its_record() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let parent = issue_to(&fixture, SESSION, "shop-push");
    let from = broker(&fixture).store().grant(&parent).unwrap().unwrap();
    let grants = fixture.env.state.join("broker/grants");
    let dir = fixture.env.store().session_dir(SESSION);
    let child = RefCell::new(None);
    let temporary = format!("tmp-{}", std::process::id());
    let halfway = || {
        let (ids, _) = broker(&fixture).store().session_grants(SESSION);
        let new = ids.into_iter().find(|grant| grant.id != parent).unwrap();
        // Of what an issue writes, only the log is there, and that only up to the gate's answer.
        let before: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|entry| entry.path().is_file())
            .map(|entry| (entry.path(), std::fs::read(entry.path()).unwrap()))
            .collect();
        let issue = ops::Issue {
            session: SESSION.to_owned(),
            holder: None,
            root: "credential://broker/shop-read".to_owned(),
            grant: new.node.clone(),
            parent: Some(from.node.clone()),
            sensitivity: Sensitivity::High,
            delegation: None,
        };
        let issuing = ops::begin_issue(&fixture.env, &issue).unwrap();
        issuing.record(&fixture.env, json!({})).unwrap();
        let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
        for (path, contents) in before {
            std::fs::write(path, contents).unwrap();
        }
        let answers = |line: &&str| {
            let entry: LogEntry = serde_json::from_str(line).unwrap();
            matches!(entry.event.body, EventBody::Decision { resource: Some(on), .. }
                if on.0 == new.node)
        };
        let cut: String = log
            .lines()
            .take_while(|line| !answers(line))
            .map(|line| line.to_owned() + "\n")
            .collect();
        assert!(cut.contains(&new.node) && cut.len() < log.len());
        std::fs::write(dir.join("log.jsonl"), cut).unwrap();
        for id in [&parent, &new.id] {
            std::fs::create_dir(grants.join(id).with_extension(&temporary)).unwrap();
        }
        child.replace(Some(new.id));
    };
    let session = FailsAfterRecording(GuardSession::new(&fixture.env, SESSION), Some(&halfway));
    let refused = broker(&fixture).issue_in(
        &session,
        &CredentialRequest {
            credential: "shop-read".to_owned(),
            holder: None,
            parent: Some(parent.clone()),
            delegation: None,
        },
    );
    let why = refused.map(|_| ()).unwrap_err();
    assert!(why.contains("could not be updated"), "{why}");
    // There is room again, and somebody asks for the parent.
    let child = child.take().unwrap();
    for id in [&parent, &child] {
        std::fs::remove_dir(grants.join(id).with_extension(&temporary)).unwrap();
    }
    let broker = broker(&fixture);
    let revoked = broker
        .revoke(std::slice::from_ref(&parent), BUDGET)
        .unwrap();
    let again = broker.cascade_all(BUDGET);
    assert_eq!(broker.still_open().0, [], "{revoked:?} {again:?}");
    let standing = broker.standing(SESSION).unwrap();
    assert_eq!(standing.len(), 2, "{standing:?}");
    let dead = |one: &receipt::Revoked| one.outcome == receipt::Outcome::ProvenDead;
    assert!(standing.iter().all(dead), "{standing:?}");
    assert_eq!(fixture.github.live_tokens(), 0);
}

/// Its server may not heed the expiry. Without the log, nobody else asks for it.
#[test]
fn an_exposed_session_that_lost_its_log_asks_for_what_has_just_expired() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let id = issue_to(&fixture, SESSION, "shop-push");
    std::fs::remove_dir_all(fixture.env.store().session_dir(SESSION)).unwrap();
    fixture.start(SESSION);
    change(&fixture, &id, |grant| {
        grant["expires_ms"] = json!(now_ms() - 60_000);
    });
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    fixture.read_web(SESSION);
    let broker = broker(&fixture);
    let _ = broker.cascade_all(Duration::from_secs(1));
    assert_eq!(broker.still_open().0.len(), 1, "it still works");
    github_forgets(&fixture);
    let reports = broker.cascade_all(BUDGET);
    assert!(verified(&fixture, &id), "{reports:?}");
    assert_eq!(broker.still_open().0, []);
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

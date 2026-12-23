//! What a receipt, a notice and the broker's records may claim about a revocation (ADR-0024).
//!
//! Receipts, grants and log entries are read as JSON here, as someone other than the broker would
//! read them.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod support;

use std::time::Duration;

use sanitaire_broker::{Broker, IssueRequest, receipt};
use sanitaire_guard::{engine::now_ms, ops};
use serde_json::{Value, json};
use support::{Fixture, MockBao, MockGitHub};

const SESSION: &str = "0d6b2f7e-3a51-4c94-8e07-5b9c1f2d3a48";
const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const BUDGET: Duration = Duration::from_secs(3);

fn broker(fixture: &Fixture) -> Broker {
    Broker::open(&fixture.env).unwrap().expect("broker.toml")
}

/// Issues a credential to the session's main agent, and returns its grant's id and node.
fn issue(fixture: &Fixture, credential: &str) -> (String, String) {
    let issued = broker(fixture)
        .issue(&IssueRequest {
            credential: credential.to_owned(),
            session: SESSION.to_owned(),
            holder: None,
            parent: None,
            delegation: None,
        })
        .unwrap();
    (issued.grant.id, issued.grant.node)
}

fn grant(fixture: &Fixture, id: &str) -> Value {
    let path = fixture.env.state.join(format!("broker/grants/{id}.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Rewrites a stored grant, as time passing would.
fn change(fixture: &Fixture, id: &str, edit: impl Fn(&mut Value)) {
    let path = fixture.env.state.join(format!("broker/grants/{id}.json"));
    let mut value = grant(fixture, id);
    edit(&mut value);
    std::fs::write(path, value.to_string()).unwrap();
}

/// Makes a grant expire `ago` milliseconds ago, with its next probe due now.
fn expire(fixture: &Fixture, id: &str, ago: u64) {
    change(fixture, id, |grant| {
        grant["expires_ms"] = json!(now_ms() - ago);
        if grant["revocation"].is_object() {
            grant["revocation"]["next_ms"] = json!(0);
        }
    });
}

/// The bodies of the log's events of one type.
fn events(fixture: &Fixture, kind: &str) -> Vec<Value> {
    ops::log(&fixture.env, SESSION)
        .unwrap()
        .iter()
        .map(|entry| serde_json::to_value(&entry.event.body).unwrap())
        .filter(|body| body["type"] == kind)
        .collect()
}

/// The receipts written, oldest incident first.
fn receipts(fixture: &Fixture) -> Vec<Value> {
    let mut receipts: Vec<(u64, Value)> =
        std::fs::read_dir(fixture.env.state.join("broker/receipts"))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|entry| {
                        let modified = entry.metadata().unwrap().modified().unwrap();
                        let at = modified
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_nanos();
                        let value =
                            serde_json::from_slice(&std::fs::read(entry.path()).unwrap()).unwrap();
                        (u64::try_from(at).unwrap(), value)
                    })
                    .collect()
            })
            .unwrap_or_default();
    receipts.sort_by_key(|(at, _)| *at);
    receipts.into_iter().map(|(_, value)| value).collect()
}

/// The verdict on a receipt, as JSON.
fn verdict(fixture: &Fixture, receipt: &Value) -> (bool, bool, Value) {
    let bundle: receipt::Bundle = serde_json::from_value(receipt.clone()).unwrap();
    let verification = receipt::verify(&bundle, Some(&fixture.checkpoint_key(SESSION)));
    (
        verification.valid(),
        verification.complete(),
        serde_json::to_value(&verification).unwrap(),
    )
}

fn probes_sent(fixture: &Fixture) -> usize {
    fixture
        .github
        .server
        .count("GET", "/installation/repositories")
}

/// GitHub stops honoring every token, as it does at their expiry.
fn github_forgets(fixture: &Fixture) {
    for token in fixture.github.state.lock().unwrap().tokens.values_mut() {
        token.revoked = true;
        token.lag = 0;
    }
}

// ----- Expiry is not proof --------------------------------------------------------------------

#[test]
fn an_expired_credential_nobody_can_probe_is_closed_without_proof() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, node) = issue(&fixture, "shop-push");
    expire(&fixture, &id, 2 * MINUTE);
    change(&fixture, &id, |grant| {
        grant.as_object_mut().unwrap().remove("sealed");
    });
    let before = probes_sent(&fixture);
    let rendered = fixture.read_web(SESSION);

    assert_eq!(probes_sent(&fixture), before, "no probe could run");
    assert_eq!(
        events(&fixture, "revocation_probed"),
        Vec::<Value>::new(),
        "so none may be recorded"
    );
    let closed = events(&fixture, "revocation_closed");
    assert_eq!(closed.len(), 1, "{closed:?}");
    assert_eq!(closed[0]["credential"], node.as_str());
    assert_eq!(closed[0]["outcome"], "expired");
    assert!(
        rendered
            .stdout
            .contains("expired before any probe saw them dead, so not proven"),
        "{rendered:?}"
    );

    let receipts = receipts(&fixture);
    assert_eq!(receipts.len(), 1);
    let (valid, complete, verification) = verdict(&fixture, &receipts[0]);
    assert!(valid, "{verification}");
    assert!(!complete, "expiry is not proof");
    assert_eq!(verification["revocations"][0]["outcome"], "expired");
    assert_eq!(verification["revocations"][0]["window_ms"], 0);
    assert_eq!(verification["unverified"], json!([node]));
}

#[test]
fn a_probe_after_expiry_is_proof_of_death_but_not_of_revocation() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "shop-push");
    expire(&fixture, &id, 2 * MINUTE);
    github_forgets(&fixture);
    let before = probes_sent(&fixture);
    let rendered = fixture.read_web(SESSION);

    assert_eq!(
        probes_sent(&fixture),
        before + 1,
        "the kept secret lets a probe run"
    );
    assert!(
        rendered
            .stdout
            .contains("nothing shows the revocation itself worked"),
        "{rendered:?}"
    );
    let (_, complete, verification) = verdict(&fixture, &receipts(&fixture)[0]);
    assert!(complete, "{verification}");
    assert_eq!(verification["revocations"][0]["outcome"], "proven_dead");
    assert_eq!(verification["revocations"][0]["dead_after_expiry"], true);
    assert!(
        grant(&fixture, &id).get("sealed").is_none(),
        "proven dead, so the secret is erased"
    );
}

// ----- A revocation always ends ---------------------------------------------------------------

/// A session whose credential GitHub revoked while every probe failed.
fn accepted_but_never_probed() -> (Fixture, String) {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "shop-push");
    fixture.github.state.lock().unwrap().probe_status = Some(502);
    fixture.read_web(SESSION);
    assert_eq!(fixture.github.live_tokens(), 0, "GitHub accepted it");
    assert!(broker(&fixture).store().has_pending(SESSION));
    (fixture, id)
}

#[test]
fn a_revocation_no_probe_settled_before_expiry_is_settled_after_it() {
    let (fixture, id) = accepted_but_never_probed();
    // The token expires, and only then does GitHub answer again.
    expire(&fixture, &id, 2 * MINUTE);
    fixture.github.state.lock().unwrap().probe_status = None;
    broker(&fixture).cascade(SESSION, BUDGET);

    let grant = grant(&fixture, &id);
    assert!(
        grant["revocation"]["verified_ms"].is_u64(),
        "a later probe settles it: {grant}"
    );
    assert!(!broker(&fixture).store().has_pending(SESSION));
    assert_eq!(receipts(&fixture).len(), 1);
}

#[test]
fn the_secret_is_kept_for_a_day_and_erased_only_after_one_more_probe() {
    let (fixture, id) = accepted_but_never_probed();
    expire(&fixture, &id, 23 * HOUR);
    broker(&fixture).cascade(SESSION, Duration::from_millis(300));
    let kept = grant(&fixture, &id);
    assert!(kept["sealed"].is_string(), "{kept}");
    assert!(broker(&fixture).store().has_pending(SESSION));

    // Nothing ran for days. One last probe still comes before the secret goes.
    expire(&fixture, &id, 90 * HOUR);
    let before = probes_sent(&fixture);
    broker(&fixture).cascade(SESSION, BUDGET);
    assert_eq!(probes_sent(&fixture), before + 1);
    let closed = grant(&fixture, &id);
    assert!(closed.get("sealed").is_none(), "{closed}");
    assert!(!broker(&fixture).store().has_pending(SESSION));
    assert!(!fixture.env.store().has_queued_revocations(SESSION));
    let (valid, complete, verification) = verdict(&fixture, &receipts(&fixture)[0]);
    assert!(valid && !complete, "{verification}");
    assert_eq!(verification["revocations"][0]["outcome"], "expired");
}

#[test]
fn a_credential_working_after_its_expiry_is_never_closed_as_expired() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, node) = issue(&fixture, "shop-push");
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    fixture.read_web(SESSION);
    expire(&fixture, &id, 90 * HOUR);
    let report = broker(&fixture).cascade(SESSION, Duration::from_secs(2));
    let notice = report.notice().unwrap();
    assert!(
        notice.contains("working after the expiry their issuer set") && notice.contains(&node),
        "{notice}"
    );
    // A probe that cannot tell does not undo what the one before it saw.
    fixture.github.state.lock().unwrap().probe_status = Some(502);
    expire(&fixture, &id, 91 * HOUR);
    broker(&fixture).cascade(SESSION, Duration::from_millis(300));
    let open = grant(&fixture, &id);
    assert!(open["sealed"].is_string(), "still needed to probe: {open}");
    assert_eq!(events(&fixture, "revocation_closed"), Vec::<Value>::new());
    assert!(receipts(&fixture).is_empty(), "nothing has ended");

    // Once a probe sees it dead, it ends.
    fixture.github.state.lock().unwrap().probe_status = None;
    github_forgets(&fixture);
    expire(&fixture, &id, 92 * HOUR);
    broker(&fixture).cascade(SESSION, BUDGET);
    assert_eq!(receipts(&fixture).len(), 1);
}

#[test]
fn a_live_probe_before_expiry_does_not_keep_a_revocation_open_for_good() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "shop-push");
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    fixture.read_web(SESSION);
    fixture.github.state.lock().unwrap().probe_status = Some(502);
    expire(&fixture, &id, 25 * HOUR);
    broker(&fixture).cascade(SESSION, BUDGET);
    let (valid, complete, verification) = verdict(&fixture, &receipts(&fixture)[0]);
    assert!(valid && !complete, "{verification}");
    let revoked = &verification["revocations"][0];
    assert_eq!(revoked["outcome"], "expired");
    assert!(
        revoked["seen_live_ms"].is_u64(),
        "and the receipt still says it was seen working: {revoked}"
    );
}

#[test]
fn a_secret_nobody_asked_to_revoke_goes_a_day_after_expiry() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (old, _) = issue(&fixture, "shop-push");
    let (recent, _) = issue(&fixture, "shop-read");
    expire(&fixture, &old, 25 * HOUR);
    expire(&fixture, &recent, HOUR);
    broker(&fixture).cascade(SESSION, BUDGET);
    assert!(grant(&fixture, &old).get("sealed").is_none());
    assert!(grant(&fixture, &recent)["sealed"].is_string());

    // One another session has queued is left for its last probe.
    let other = "7e1a9c30-55d2-4b7f-a6c8-2f4e6d8b0a19";
    fixture.start(other);
    let queued = broker(&fixture)
        .issue(&IssueRequest {
            credential: "shop-push".to_owned(),
            session: other.to_owned(),
            holder: None,
            parent: None,
            delegation: None,
        })
        .unwrap()
        .grant
        .id;
    fixture.read_web_with(other, &sanitaire_guard::NoRevoker);
    expire(&fixture, &queued, 25 * HOUR);
    broker(&fixture).cascade(SESSION, BUDGET);
    assert!(grant(&fixture, &queued)["sealed"].is_string());

    // `broker verify` does the same, although no session has anything to revoke.
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (old, _) = issue(&fixture, "shop-push");
    let (recent, _) = issue(&fixture, "shop-read");
    expire(&fixture, &old, 25 * HOUR);
    expire(&fixture, &recent, HOUR);
    let reports = broker(&fixture).cascade_all(BUDGET);
    assert!(reports.is_empty(), "{reports:?}");
    assert!(grant(&fixture, &old).get("sealed").is_none());
    assert!(grant(&fixture, &recent)["sealed"].is_string());
}

// ----- What a probe saw is said at once -------------------------------------------------------

#[test]
fn the_first_live_probe_is_reported_as_still_working() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, node) = issue(&fixture, "shop-push");
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    let rendered = fixture.read_web(SESSION);
    assert!(
        rendered.stdout.contains("STILL WORKING when last probed")
            && rendered.stdout.contains(&node),
        "{rendered:?}"
    );
    let stored = broker(&fixture).store().grant(&id).unwrap().unwrap();
    assert_eq!(stored.status(now_ms()), "STILL WORKING when last probed");
    let live: Vec<Value> = events(&fixture, "revocation_probed");
    assert!(
        !live.is_empty() && live.iter().all(|probe| probe["live"] == true),
        "{live:?}"
    );
}

#[test]
fn a_probe_that_could_not_tell_is_not_reported_as_still_working() {
    let (fixture, id) = accepted_but_never_probed();
    let stored = broker(&fixture).store().grant(&id).unwrap().unwrap();
    assert_eq!(stored.status(now_ms()), "revoked, not yet verified");
    assert!(
        events(&fixture, "revocation_probed")
            .iter()
            .all(|probe| probe.get("live").is_none())
    );
}

// ----- One receipt per incident, with its own cause -------------------------------------------

#[test]
fn an_operators_request_is_not_blamed_on_an_earlier_exposure() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (_, first) = issue(&fixture, "shop-push");
    fixture.read_web(SESSION);
    ops::release(&fixture.env, SESSION).unwrap();
    let (id, second) = issue(&fixture, "shop-push");
    broker(&fixture)
        .revoke(std::slice::from_ref(&id), BUDGET)
        .unwrap();

    let receipts = receipts(&fixture);
    assert_eq!(receipts.len(), 2);
    let main = format!("agent://claude-code/{SESSION}");
    let (_, complete, fence) = verdict(&fixture, &receipts[0]);
    assert!(complete, "{fence}");
    assert_eq!(receipts[0]["receipt"]["patient_zero"], main.as_str());
    assert_eq!(fence["incident"]["credentials"], json!([first]));
    assert_eq!(fence["incident"]["cause"]["node"], main.as_str());
    assert!(
        fence["incident"]["cause"]["source"]
            .as_str()
            .unwrap()
            .contains("forum.example.net"),
        "{fence}"
    );

    let (_, complete, operator) = verdict(&fixture, &receipts[1]);
    assert!(complete, "{operator}");
    assert!(
        receipts[1]["receipt"].get("patient_zero").is_none(),
        "nothing exposed it: {}",
        receipts[1]["receipt"]
    );
    assert_eq!(operator["incident"]["cause"], Value::Null);
    assert_eq!(operator["incident"]["credentials"], json!([second]));
}

#[test]
fn a_receipt_covers_its_own_incident_and_lists_what_is_open_elsewhere() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (_, stuck) = issue(&fixture, "manifest");
    let (id, _) = issue(&fixture, "shop-push");
    // An operator revokes one; then the session is exposed and the static one cannot be revoked.
    broker(&fixture)
        .revoke(std::slice::from_ref(&id), BUDGET)
        .unwrap();
    fixture.read_web(SESSION);
    let receipts = receipts(&fixture);
    assert_eq!(receipts.len(), 2);
    let (valid, complete, fence) = verdict(&fixture, &receipts[1]);
    assert!(valid && !complete, "{fence}");
    assert_eq!(fence["rotate"], json!([stuck]));
    // The first receipt's incident stays complete, whatever happened later.
    assert!(verdict(&fixture, &receipts[0]).1);

    // A receipt that claims another incident's cause or credentials is not valid.
    let mut swapped = receipts[1].clone();
    swapped["receipt"]["incident"] = receipts[0]["receipt"]["incident"].clone();
    let (valid, _, verification) = verdict(&fixture, &swapped);
    assert!(!valid, "{verification}");
    let mut unknown = receipts[0].clone();
    unknown["receipt"]["incident"] = json!("revocation:elsewhere:1");
    assert!(!verdict(&fixture, &unknown).0);
}

#[test]
fn a_receipt_in_the_old_format_is_refused_and_says_why() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    fixture.read_web(SESSION);
    let mut old = receipts(&fixture).pop().unwrap();
    assert_eq!(old["format"], "sanitaire.receipt/v2");
    assert!(receipt::read(old.to_string().as_bytes()).is_ok());
    old["format"] = json!("sanitaire.receipt/v1");
    let error = receipt::read(old.to_string().as_bytes()).unwrap_err();
    assert!(
        error.contains("sanitaire.receipt/v1") && error.contains("no longer accepted"),
        "{error}"
    );
    assert!(!verdict(&fixture, &old).0);
}

#[test]
fn a_receipt_with_an_event_of_an_unknown_kind_is_refused() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    fixture.read_web(SESSION);
    let mut newer = receipts(&fixture).pop().unwrap();
    let mut entry = newer["entries"][0].clone();
    entry["event"]["body"] = json!({ "type": "from_the_future" });
    newer["entries"].as_array_mut().unwrap().push(entry);
    let error = receipt::read(newer.to_string().as_bytes()).unwrap_err();
    assert!(error.contains("from_the_future"), "{error}");
}

/// A log written before the fix, in which an expiry stands as a probe that proved the credential
/// dead, proves nothing in a new receipt either.
#[test]
fn an_expiry_an_earlier_version_logged_as_a_probe_is_not_proof() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, node) = issue(&fixture, "shop-push");
    fixture.read_web_with(SESSION, &sanitaire_guard::NoRevoker);
    let none_ran = "none: it expired 2 min before this revocation and its secret was erased";
    ops::record_probes(
        &fixture.env,
        SESSION,
        &[ops::Probe {
            credential: node,
            probe: none_ran.to_owned(),
            observed: "the backend stops honoring it at the expiry it set".to_owned(),
            verified: true,
            live: false,
            expires_ms: None,
            asked_ms: None,
        }],
    )
    .unwrap();
    let revoked = receipt::revocations(&ops::log(&fixture.env, SESSION).unwrap());
    assert_eq!(revoked[0].outcome, receipt::Outcome::Expired);
    assert_eq!(revoked[0].verified_by, None);

    let at = now_ms();
    change(&fixture, &id, |grant| {
        grant["revocation"] = json!({
            "requested_ms": at, "order": 0, "verified_ms": at, "logged": true,
            "probes": [{ "at_ms": at, "probe": none_ran, "observed": "-", "sight": "dead" }],
        });
    });
    let stored = broker(&fixture).store().grant(&id).unwrap().unwrap();
    assert!(!stored.verified());
    assert_eq!(stored.status(now_ms()), "expired, never proven dead");
}

#[test]
fn a_receipt_relabelled_with_another_session_is_not_valid() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    fixture.read_web(SESSION);
    let mut other = receipts(&fixture).pop().unwrap();
    assert!(verdict(&fixture, &other).0);
    let name = "5a1f0e2d-7b3c-4d9e-8f60-2c4b6a8d0e1f";
    let incident = other["receipt"]["incident"].as_str().unwrap();
    other["receipt"]["incident"] = json!(incident.replace(SESSION, name));
    other["session"] = json!(name);
    let (valid, _, verification) = verdict(&fixture, &other);
    assert!(!valid, "{verification}");
}

/// Every way to change one place of a JSON value: each number, text, flag or null altered, and in each
/// list or object one member dropped, repeated or added.
fn edits(value: &Value) -> Vec<Value> {
    let mut changed = Vec::new();
    match value {
        Value::Null => changed.push(json!("x")),
        Value::Bool(flag) => changed.push(json!(!flag)),
        Value::Number(number) => changed.push(json!(number.as_u64().unwrap() + 1)),
        Value::String(text) => {
            changed.push(json!(format!("{text}0")));
            changed.push(json!(""));
            changed.push(json!(text.to_uppercase()));
        }
        Value::Array(items) => {
            let mut longer = items.clone();
            longer.push(items.first().cloned().unwrap_or_else(|| json!("x")));
            changed.push(Value::Array(longer));
            for at in 0..items.len() {
                let mut shorter = items.clone();
                shorter.remove(at);
                changed.push(Value::Array(shorter));
                changed.extend(edits(&items[at]).into_iter().map(|edited| {
                    let mut items = items.clone();
                    items[at] = edited;
                    Value::Array(items)
                }));
            }
        }
        Value::Object(members) => {
            let mut more = members.clone();
            more.insert("extra".to_owned(), json!("x"));
            changed.push(Value::Object(more));
            for name in members.keys() {
                let mut fewer = members.clone();
                fewer.remove(name);
                changed.push(Value::Object(fewer));
                changed.extend(edits(&members[name]).into_iter().map(|edited| {
                    let mut members = members.clone();
                    members.insert(name.clone(), edited);
                    Value::Object(members)
                }));
            }
        }
    }
    changed.retain(|edited| edited != value);
    changed
}

/// Where two values first differ, for a message.
fn difference(one: &Value, other: &Value) -> String {
    let path = |at: &str, one: &Value, other: &Value| format!("/{at}{}", difference(one, other));
    match (one, other) {
        (Value::Object(a), Value::Object(b)) if a.keys().eq(b.keys()) => a
            .iter()
            .find(|(name, value)| b[*name] != **value)
            .map(|(name, value)| path(name, value, &b[name]))
            .unwrap_or_default(),
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => (0..a.len())
            .find(|&at| a[at] != b[at])
            .map(|at| path(&at.to_string(), &a[at], &b[at]))
            .unwrap_or_default(),
        _ => format!(": {one} became {other}"),
    }
}

#[test]
fn a_receipt_with_any_part_changed_is_refused() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    fixture.read_web(SESSION);
    let whole = receipts(&fixture).pop().unwrap();
    let key = fixture.checkpoint_key(SESSION);
    let accepted = |receipt: &Value| {
        receipt::read(receipt.to_string().as_bytes())
            .is_ok_and(|bundle| receipt::verify(&bundle, Some(&key)).valid())
    };
    assert!(accepted(&whole));

    let edits = edits(&whole);
    assert!(edits.len() > 500, "{}", edits.len());
    let missed: Vec<String> = edits
        .iter()
        .filter(|edited| accepted(edited))
        .map(|edited| difference(&whole, edited))
        .collect();
    assert_eq!(missed, Vec::<String>::new(), "accepted, though changed");

    // Another reader could take the first of two, and this one the last.
    let text = whole.to_string();
    let twice = text.replacen(
        "\"receipt\":{",
        "\"receipt\":{\"incident\":\"revocation:elsewhere:1\",",
        1,
    );
    assert_ne!(twice, text);
    assert!(receipt::read(twice.as_bytes()).is_err());
}

/// An incomplete receipt cannot borrow the claims of a complete one, although both are signed, are
/// of the same session, and the longer log bears out what the shorter one's receipt says.
#[test]
fn a_receipt_cannot_take_another_incidents_place() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    fixture.read_web(SESSION);
    ops::release(&fixture.env, SESSION).unwrap();
    issue(&fixture, "manifest");
    fixture.read_web(SESSION);
    let receipts = receipts(&fixture);
    assert_eq!(receipts.len(), 2);
    assert!(verdict(&fixture, &receipts[0]).1, "the first is complete");
    assert!(!verdict(&fixture, &receipts[1]).1, "the second is not");

    let mut spliced = receipts[1].clone();
    for field in ["incident", "patient_zero", "exposed", "probes"] {
        spliced["receipt"][field] = receipts[0]["receipt"][field].clone();
    }
    for signature in [&receipts[0]["signature"], &receipts[1]["signature"]] {
        spliced["signature"] = signature.clone();
        let (valid, complete, verification) = verdict(&fixture, &spliced);
        assert!(!valid && !complete, "{verification}");
    }
}

/// The queue cannot be read while another process holds the session. A secret whose revocation may
/// be waiting in it must survive that.
#[test]
fn a_secret_is_kept_while_the_queue_cannot_be_read() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "shop-push");
    fixture.read_web_with(SESSION, &sanitaire_guard::NoRevoker);
    expire(&fixture, &id, 25 * HOUR);
    let held = fixture.env.store().lock(SESSION).unwrap();
    let report = broker(&fixture).cascade(SESSION, BUDGET);
    drop(held);
    assert!(!report.errors.is_empty());
    assert!(grant(&fixture, &id)["sealed"].is_string());
}

/// Two agents, each holding a credential, exposed by two sources within one commit; then an
/// operator's request. Each incident has its own cause, whatever its place in the log.
#[test]
fn agents_fenced_together_get_a_receipt_each_naming_their_own_source() {
    use sanitaire_kernel::Kernel;
    use sanitaire_schema::{
        ClockConfig, Confidentiality, EdgeKind, GateAction, GateRequest, Integrity, KernelConfig,
        Label, NodeId, NodeKind, Sensitivity, Verdict,
    };

    let node = |id: &str| NodeId(id.to_owned());
    let mut kernel = Kernel::new(KernelConfig {
        kernel: node("spiffe://example.org/sanitaire/test"),
        episode: "claude-code/together".to_owned(),
        clock: ClockConfig::Manual {
            start_ms: 1_795_000_000_000,
            step_ms: 1,
        },
        key_seed: Some("07".repeat(32)),
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: std::collections::BTreeMap::new(),
    })
    .unwrap();
    let third = "credential://broker/reports/g-3";
    let pairs = [
        (
            "agent://a",
            "feed://one.example.net",
            "credential://broker/reports/g-1",
        ),
        (
            "agent://b",
            "feed://two.example.net",
            "credential://broker/reports/g-2",
        ),
    ];
    for (agent, feed, credential) in pairs {
        for (id, kind, level) in [
            (agent, NodeKind::Agent, None),
            (feed, NodeKind::Feed, None),
            (credential, NodeKind::Credential, Some(Sensitivity::High)),
        ] {
            kernel.register_node(node(id), kind, level, None).unwrap();
        }
        let ruling = kernel
            .decide(&GateRequest {
                subject: node(agent),
                action: GateAction::RequestCredential,
                resource: node(credential),
                arguments: std::collections::BTreeMap::new(),
                recipient: None,
            })
            .unwrap();
        assert_eq!(ruling.verdict, Verdict::Allow);
    }
    kernel
        .register_node(
            node(third),
            NodeKind::Credential,
            Some(Sensitivity::High),
            None,
        )
        .unwrap();
    for (agent, feed, _) in pairs {
        let label = Label {
            integrity: Integrity::Untrusted,
            confidentiality: Confidentiality::Public,
            origins: std::iter::once(node(feed)).collect(),
            endorsements: Vec::new(),
        };
        kernel
            .record_edge(&node(feed), &node(agent), EdgeKind::Reads, label)
            .unwrap();
    }
    kernel.revoke(&node(third), "test".to_owned()).unwrap();

    let incidents = receipt::incidents(kernel.log());
    assert_eq!(incidents.len(), 3, "{incidents:?}");
    for (incident, (agent, feed, credential)) in incidents.iter().zip(pairs) {
        let cause = incident.cause.as_ref().unwrap();
        assert_eq!(cause.patient_zero.as_deref(), Some(agent));
        assert_eq!(cause.source.as_deref(), Some(feed));
        assert_eq!(incident.credentials, [credential]);
    }
    assert_eq!(incidents[2].cause, None, "an operator asked");

    let checkpoint = kernel.checkpoint().unwrap();
    let info = kernel.info().unwrap();
    let bundle = receipt::build(
        "together",
        ops::SealedLog {
            entries: kernel.log().to_vec(),
            checkpoint,
            checkpoint_key: info.checkpoint_key.clone(),
            policy_hash: info.policy_hash,
        },
        &incidents[1],
        &"07".repeat(32),
    )
    .unwrap();
    let verification = receipt::verify(&bundle, Some(&info.checkpoint_key));
    assert!(verification.valid(), "{verification:?}");
    assert_eq!(verification.unverified, [pairs[1].2]);
    assert_eq!(
        verification
            .elsewhere
            .iter()
            .map(|revoked| revoked.credential.as_str())
            .collect::<Vec<_>>(),
        [pairs[0].2, third],
        "the others are listed apart"
    );
    // Naming the other agent is caught by the log as well as by the signature.
    let mut wrong = bundle;
    wrong.receipt.patient_zero = Some(node("agent://a"));
    let problems = receipt::verify(&wrong, Some(&info.checkpoint_key)).problems;
    assert_eq!(problems.len(), 2, "{problems:?}");
}

// ----- Only the server that issued a credential can show it dead -------------------------------

/// Points `broker.toml` at another server.
fn repoint(fixture: &Fixture, from: &str, to: &str) {
    let path = fixture.env.state.join("broker.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    assert!(config.contains(from));
    std::fs::write(path, config.replace(from, to)).unwrap();
}

/// Makes a grant's next probe due now.
fn due(fixture: &Fixture, id: &str) {
    change(fixture, id, |grant| {
        grant["revocation"]["next_ms"] = json!(0);
    });
}

/// Nothing may say that this revocation worked, or that it is over.
fn assert_open(fixture: &Fixture, id: &str) {
    let grant = grant(fixture, id);
    assert!(grant["revocation"].is_object(), "{grant}");
    assert!(grant["revocation"].get("verified_ms").is_none(), "{grant}");
    assert!(broker(fixture).store().has_pending(SESSION));
    assert!(
        events(fixture, "revocation_probed")
            .iter()
            .all(|probe| probe["verified"] == false)
    );
    assert!(receipts(fixture).is_empty());
}

#[test]
fn a_proxy_that_refuses_everything_proves_nothing() {
    let answers = [
        json!({ "error": "sign in to the network first" }),
        // Even in GitHub's own words: it refuses the App's own request as well.
        json!({ "message": "Bad credentials", "documentation_url": "https://docs.github.com/rest" }),
    ];
    for answer in answers {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let (id, _) = issue(&fixture, "shop-push");
        fixture.github.state.lock().unwrap().intercepted = Some((401, answer.clone()));
        fixture.read_web(SESSION);
        assert_eq!(fixture.github.live_tokens(), 1, "GitHub was never asked");
        assert_open(&fixture, &id);
        let stored = grant(&fixture, &id);
        assert!(
            stored["revocation"].get("revoked").is_none(),
            "and the revocation itself is still to be done: {stored}"
        );

        // Once GitHub answers again, the token is revoked there and proven dead.
        fixture.github.state.lock().unwrap().intercepted = None;
        due(&fixture, &id);
        broker(&fixture).cascade(SESSION, BUDGET);
        assert_eq!(fixture.github.live_tokens(), 0);
        assert!(verdict(&fixture, &receipts(&fixture)[0]).1, "{answer}");
    }
}

/// The revocation went through, and then only the probes met the proxy.
#[test]
fn a_probe_is_no_proof_if_the_apps_own_request_is_refused_too() {
    let (fixture, id) = accepted_but_never_probed();
    fixture.github.state.lock().unwrap().probe_status = None;
    fixture.github.state.lock().unwrap().hide_installation = true;
    due(&fixture, &id);
    broker(&fixture).cascade(SESSION, Duration::from_secs(2));
    assert_open(&fixture, &id);
    let probes = events(&fixture, "revocation_probed");
    let observed = probes.last().unwrap()["observed"].as_str().unwrap();
    assert!(
        observed.contains("401 Bad credentials") && observed.contains("404 Not Found"),
        "the log says why it does not count: {observed}"
    );
}

/// Something in between lets the broker's own request through and answers the probe itself, with the
/// status a dead token gets. The words are not the server's, so it proves nothing.
#[test]
fn an_answer_is_no_proof_unless_it_is_in_the_servers_own_words() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (github, _) = issue(&fixture, "shop-push");
    let (bao, _) = issue(&fixture, "reports");
    {
        let mut state = fixture.github.state.lock().unwrap();
        state.ignore_revoke = true;
        state.probe_status = Some(401);
    }
    fixture.bao.state.lock().unwrap().probe_answer =
        Some((400, json!({ "errors": ["bad request"] })));
    fixture.read_web(SESSION);
    assert_eq!(fixture.github.live_tokens(), 1, "it still works");
    for id in [github, bao] {
        assert_open(&fixture, &id);
        let node = &grant(&fixture, &id)["node"];
        assert!(
            events(&fixture, "revocation_probed")
                .iter()
                .any(|probe| &probe["credential"] == node),
            "a probe of {node} ran"
        );
    }
}

#[test]
fn an_openbao_answer_is_no_proof_if_the_brokers_own_token_is_refused_too() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "reports");
    fixture.bao.state.lock().unwrap().intercepted =
        Some((400, json!({ "errors": ["invalid accessor"] })));
    fixture.read_web(SESSION);
    assert_eq!(fixture.bao.live_tokens(), 1);
    assert_open(&fixture, &id);
}

#[test]
fn a_credential_is_refused_if_no_probe_of_it_could_ever_count() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    fixture.github.state.lock().unwrap().hide_installation = true;
    let error = broker(&fixture)
        .issue(&IssueRequest {
            credential: "shop-push".to_owned(),
            session: SESSION.to_owned(),
            holder: None,
            parent: None,
            delegation: None,
        })
        .unwrap_err();
    // Without the text: CodeQL takes it for a secret written to a log.
    assert!(error.contains("404 Not Found") && error.contains("it was revoked again"));
    assert_eq!(fixture.github.live_tokens(), 0);
}

#[test]
fn another_github_server_can_neither_revoke_nor_show_a_token_dead() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "shop-push");
    let other = MockGitHub::start();
    let (ours, theirs) = (&fixture.github.server.url, &other.server.url);
    repoint(&fixture, ours, theirs);
    let rendered = fixture.read_web(SESSION);

    assert_eq!(fixture.github.live_tokens(), 1);
    assert_open(&fixture, &id);
    assert!(
        rendered.stdout.contains(ours.as_str()) && rendered.stdout.contains(theirs.as_str()),
        "the user is told both addresses: {rendered:?}"
    );
    assert_eq!(
        other.server.requests().len(),
        0,
        "the kept token is not sent to a server that did not issue it"
    );

    repoint(&fixture, theirs, ours);
    broker(&fixture).cascade(SESSION, BUDGET);
    assert_eq!(fixture.github.live_tokens(), 0);
    assert!(verdict(&fixture, &receipts(&fixture)[0]).1);
}

/// The new server accepts the broker's token, as when its token file was changed too.
#[test]
fn another_openbao_can_neither_revoke_nor_show_a_token_dead() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "reports");
    let other = MockBao::start();
    repoint(&fixture, &fixture.bao.server.url, &other.server.url);
    fixture.read_web(SESSION);
    assert_eq!(fixture.bao.live_tokens(), 1);
    assert_open(&fixture, &id);
    assert_eq!(other.server.requests().len(), 0);

    // It ends a day after its expiry, without proof, and says why no probe ran.
    expire(&fixture, &id, 25 * HOUR);
    broker(&fixture).cascade(SESSION, BUDGET);
    assert!(!broker(&fixture).store().has_pending(SESSION));
    let closed = events(&fixture, "revocation_closed");
    assert_eq!(closed[0]["outcome"], "expired");
    let detail = closed[0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("no probe ran") && detail.contains(other.server.url.as_str()),
        "{detail}"
    );
    let (valid, complete, verification) = verdict(&fixture, &receipts(&fixture)[0]);
    assert!(valid && !complete, "{verification}");
}

/// A grant written before the issuer was recorded.
#[test]
fn a_grant_that_does_not_name_its_server_is_revoked_but_never_proven() {
    for credential in ["shop-push", "reports"] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let (id, _) = issue(&fixture, credential);
        change(&fixture, &id, |grant| {
            assert!(grant.as_object_mut().unwrap().remove("issuer").is_some());
        });
        fixture.read_web(SESSION);
        let live = fixture.github.live_tokens() + fixture.bao.live_tokens();
        assert_eq!(live, 0, "revoked");
        assert_open(&fixture, &id);
    }

    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "shop-push");
    change(&fixture, &id, |grant| {
        grant.as_object_mut().unwrap().remove("issuer");
    });
    let stored = broker(&fixture).store().grant(&id).unwrap().unwrap();
    let url = &fixture.github.server.url;
    assert!(stored.issued_by(url));
    assert!(!stored.issued_by(&url[..url.len() - 1]), "a whole address");
}

/// The same, and `broker.toml` lost the namespace the token is in. There its accessor is unknown,
/// which reads as already revoked.
#[test]
fn an_unknown_accessor_of_another_namespace_does_not_end_a_revocation() {
    let fixture = Fixture::new();
    let (kind, namespaced) = (
        "kind = \"openbao\"",
        "kind = \"openbao\"\nnamespace = \"team-a\"",
    );
    repoint(&fixture, kind, namespaced);
    fixture.bao.state.lock().unwrap().namespace = Some("team-a".to_owned());
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "reports");
    change(&fixture, &id, |grant| {
        grant.as_object_mut().unwrap().remove("issuer");
    });
    repoint(&fixture, namespaced, kind);
    fixture.read_web(SESSION);
    assert_eq!(fixture.bao.live_tokens(), 1);
    assert_open(&fixture, &id);

    repoint(&fixture, kind, namespaced);
    broker(&fixture).cascade(SESSION, Duration::from_secs(2));
    assert_eq!(
        fixture.bao.live_tokens(),
        0,
        "asked again, in the right one"
    );
}

/// It says that the namespace is another one, but not which: somebody may have pasted a token there.
#[test]
fn the_error_about_another_namespace_shows_neither() {
    let fixture = Fixture::new();
    let kind = "kind = \"openbao\"";
    let (one, two) = (
        format!("{kind}\nnamespace = \"pasted-1\""),
        format!("{kind}\nnamespace = \"pasted-2\""),
    );
    repoint(&fixture, kind, &one);
    fixture.bao.state.lock().unwrap().namespace = Some("pasted-1".to_owned());
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "reports");
    repoint(&fixture, &one, &two);
    let reports = broker(&fixture)
        .revoke(&[id], Duration::from_secs(3))
        .unwrap();
    let said = format!("{reports:?}");
    assert!(said.contains("another namespace"), "{said}");
    assert!(!said.contains("pasted"), "{said}");
    assert_eq!(fixture.bao.live_tokens(), 1);
}

/// A record from before the issuer was stored, whose backend is now one without a server.
#[test]
fn the_error_about_a_backend_without_a_server_names_no_namespace() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let (id, _) = issue(&fixture, "reports");
    change(&fixture, &id, |grant| {
        grant.as_object_mut().unwrap().remove("issuer");
        grant["backend"] = json!("dev");
    });
    let reports = broker(&fixture)
        .revoke(&[id], Duration::from_secs(3))
        .unwrap();
    let said = format!("{reports:?}");
    assert!(said.contains("now names no server"), "{said}");
}

// ----- Whatever an issuer says about its credential, it is recorded ----------------------------

#[test]
fn a_token_with_an_absurd_lease_is_recorded_and_revoked() {
    let longest = u64::MAX / 1000;
    for lease in [0, 1 << 44, longest, longest + 1, 1 << 63, u64::MAX] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        fixture.bao.state.lock().unwrap().lease = Some(lease);
        let (id, _) = issue(&fixture, "reports");
        let stored = broker(&fixture).store().grant(&id).unwrap().unwrap();
        assert_eq!(stored.expiry(), None, "{lease} s: it never expires");
        assert_eq!(stored.status(now_ms()), "live");

        fixture.read_web(SESSION);
        assert_eq!(fixture.bao.live_tokens(), 0, "{lease} s");
        let (_, complete, verification) = verdict(&fixture, &receipts(&fixture)[0]);
        assert!(complete, "{lease} s: {verification}");
        assert_eq!(verification["revocations"][0]["dead_after_expiry"], false);
    }
}

// ----- A clock that was set back measures nothing ----------------------------------------------

/// The log of one revocation: a fence at 10:00:00, then the broker's records at the given times by
/// the machine's clock. `verified` says what each probe saw.
fn log_with_clock(at_ms: &[(i64, bool)]) -> Vec<sanitaire_schema::LogEntry> {
    use sanitaire_kernel::evidence;
    use sanitaire_schema::{Event, EventBody, EventId, Hlc, LogEntry, NodeId, SpecVersion};

    const START: u64 = 1_795_000_000_000;
    let credential = NodeId("credential://broker/reports/g-1".to_owned());
    let mut bodies = vec![
        (
            START,
            EventBody::RevocationRequested {
                credential: credential.clone(),
                derived_from: None,
                backend: "reports".to_owned(),
                order: 0,
                cause: None,
            },
        ),
        // Written in the same commit, a little later.
        (
            START + 2,
            EventBody::Released {
                node: NodeId("agent://a".to_owned()),
                criteria: Vec::new(),
                approved_by: None,
            },
        ),
    ];
    for (offset, verified) in at_ms {
        bodies.push((
            START.checked_add_signed(*offset).unwrap(),
            EventBody::RevocationProbed {
                credential: credential.clone(),
                probe: "GET https://api.example.test/token".to_owned(),
                observed: "-".to_owned(),
                verified: *verified,
                live: !verified,
                expires_ms: None,
                asked_ms: None,
            },
        ));
    }
    let (mut wall_ms, mut logical) = (0, 0);
    let mut prev_hash = evidence::GENESIS_HASH.to_owned();
    let mut entries = Vec::new();
    for (seq, (now, body)) in (1..).zip(bodies) {
        // As the kernel's clock does: never back.
        (wall_ms, logical) = if now > wall_ms {
            (now, 0)
        } else {
            (wall_ms, logical + 1)
        };
        let node = NodeId("spiffe://example.org/test".to_owned());
        let event = Event {
            spec: SpecVersion::V0_1,
            id: EventId(format!("{seq}@test")),
            episode: "claude-code/clock".to_owned(),
            hlc: Hlc {
                wall_ms,
                logical,
                node: node.0.clone(),
            },
            actor: node,
            body,
        };
        let entry_hash = evidence::entry_hash(&prev_hash, &event).unwrap();
        entries.push(LogEntry {
            seq,
            prev_hash,
            entry_hash: entry_hash.clone(),
            event,
        });
        prev_hash = entry_hash;
    }
    entries
}

#[test]
fn a_window_the_log_did_not_measure_is_not_zero() {
    let revoked = |at_ms: &[(i64, bool)]| receipt::revocations(&log_with_clock(at_ms)).remove(0);

    let ordinary = revoked(&[(900, false), (1500, true)]);
    assert_eq!(ordinary.zombie_ms, Some(1500));
    assert_eq!(ordinary.window_ms, Some(1500));
    assert_eq!(ordinary.seen_live_ms, Some(900));
    // The clock moved on for the first probe, and was set back before the second.
    let between = revoked(&[(900, false), (-3_600_000, true)]);
    assert_eq!(between.zombie_ms, None);
    assert_eq!(between.window_ms, None);
    assert_eq!(between.seen_live_ms, Some(900));

    let set_back = revoked(&[(-3_600_000, false), (-3_599_000, true)]);
    assert_eq!(set_back.outcome, receipt::Outcome::ProvenDead);
    assert_eq!(set_back.zombie_ms, None);
    assert_eq!(set_back.window_ms, None);
    assert!(set_back.seen_live, "what the probe saw still counts");
    assert_eq!(set_back.seen_live_ms, None);
}

/// The log took the request ten seconds after the broker did.
#[test]
fn durations_count_from_the_first_request_if_its_time_can_be_right() {
    use sanitaire_schema::{EventBody, NodeId, NodeKind};

    let revoked = |ago_ms: Option<i64>| {
        let mut entries = log_with_clock(&[(900, false), (1500, true)]);
        let requested_ms = entries[0].event.hlc.wall_ms;
        // It was issued a minute before.
        entries[1].event.hlc.wall_ms = requested_ms - 60_000;
        entries[1].event.body = EventBody::NodeRegistered {
            node: NodeId("credential://broker/reports/g-1".to_owned()),
            kind: NodeKind::Credential,
            sensitivity: None,
            criticality: None,
        };
        let first = ago_ms.map(|ago| requested_ms.checked_add_signed(-ago).unwrap_or(0));
        for entry in &mut entries {
            if let EventBody::RevocationProbed { asked_ms, .. } = &mut entry.event.body {
                *asked_ms = first;
            }
        }
        let revoked = receipt::revocations(&entries).remove(0);
        assert_eq!(revoked.asked_ms, first);
        assert_eq!(revoked.requested_ms, requested_ms);
        (revoked.window_ms, revoked.zombie_ms, revoked.seen_live_ms)
    };
    assert_eq!(revoked(None), (Some(1500), Some(1500), Some(900)));
    let first = (Some(11_500), Some(11_500), Some(10_900));
    assert_eq!(revoked(Some(10_000)), first);
    // Before the credential was there, no time at all, and after the log's own request.
    for wrong in [61_000, i64::MAX, -5000] {
        assert_eq!(revoked(Some(wrong)), (None, None, None), "{wrong}");
    }
}

/// The request's time came from a clock that ran an hour ahead and was then corrected.
#[test]
fn a_notice_does_not_give_a_window_that_was_not_measured() {
    let (fixture, id) = accepted_but_never_probed();
    change(&fixture, &id, |grant| {
        grant["revocation"]["requested_ms"] = json!(now_ms() + HOUR);
        grant["revocation"]["next_ms"] = json!(0);
    });
    fixture.github.state.lock().unwrap().probe_status = None;
    let report = broker(&fixture).cascade(SESSION, BUDGET);
    assert_eq!(report.verified.len(), 1, "{report:?}");
    let notice = report.notice().unwrap();
    assert!(
        notice.contains(receipt::UNMEASURED) && !notice.contains("0.0 s"),
        "{notice}"
    );
    let stored = broker(&fixture).store().grant(&id).unwrap().unwrap();
    assert!(stored.verified() && stored.zombie_ms().is_none());
}

/// Probes of several credentials are logged in one go, and each still gets its own time.
#[test]
fn probes_logged_together_are_all_measured() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    fixture.github.state.lock().unwrap().lag = 1;
    fixture.bao.state.lock().unwrap().lag = 1;
    issue(&fixture, "shop-push");
    issue(&fixture, "reports");
    fixture.read_web(SESSION);
    broker(&fixture).cascade(SESSION, BUDGET);
    let revoked = receipt::revocations(&ops::log(&fixture.env, SESSION).unwrap());
    assert_eq!(revoked.len(), 2);
    for one in revoked {
        assert_eq!(one.outcome, receipt::Outcome::ProvenDead);
        assert!(one.window_ms.is_some(), "{one:?}");
        assert!(one.seen_live && one.seen_live_ms.is_some(), "{one:?}");
    }
}

/// Whatever the last probe needs may be gone for good. The revocation still ends, without proof, and
/// the secret goes. Until then it stays open, so putting it back in time settles it.
#[test]
fn a_revocation_no_probe_can_settle_ends_a_day_after_the_expiry() {
    type Lose = fn(&Fixture, &str);
    let ways: [(&str, &str, Lose); 6] = [
        ("shop-push", "the guard's key is deleted", |fixture, _| {
            std::fs::remove_file(fixture.env.state.join("guard/key")).unwrap();
        }),
        ("shop-push", "the backend is renamed", |fixture, _| {
            repoint(fixture, "[backends.github]", "[backends.gh]");
            repoint(fixture, "backend = \"github\"", "backend = \"gh\"");
        }),
        ("shop-push", "the App's key file is gone", |fixture, _| {
            repoint(
                fixture,
                "private_key_file = \"",
                "private_key_file = \"/nonexistent",
            );
        }),
        (
            "shop-push",
            "the sealed secret is damaged",
            |fixture, id| {
                change(fixture, id, |grant| grant["sealed"] = json!("AAAA"));
            },
        ),
        ("reports", "the backend is renamed", |fixture, _| {
            repoint(fixture, "[backends.bao]", "[backends.vault]");
            repoint(fixture, "backend = \"bao\"", "backend = \"vault\"");
        }),
        (
            "reports",
            "the broker's token file is gone",
            |fixture, _| {
                repoint(fixture, "token_file = \"", "token_file = \"/nonexistent");
            },
        ),
    ];
    for (credential, what, lose) in ways {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let (id, _) = issue(&fixture, credential);
        fixture.github.state.lock().unwrap().intercepted = Some((503, json!({})));
        fixture.bao.state.lock().unwrap().intercepted = Some((503, json!({})));
        fixture.read_web(SESSION);
        lose(&fixture, &id);

        expire(&fixture, &id, 23 * HOUR);
        broker(&fixture).cascade(SESSION, Duration::from_millis(300));
        assert_open(&fixture, &id);

        expire(&fixture, &id, 25 * HOUR);
        broker(&fixture).cascade(SESSION, Duration::from_secs(2));
        let closed = grant(&fixture, &id);
        assert!(closed.get("sealed").is_none(), "{what}: {closed}");
        assert!(
            !broker(&fixture).store().has_pending(SESSION),
            "{what}: {closed}"
        );
        assert!(
            closed["revocation"].get("verified_ms").is_none(),
            "{what}: {closed}"
        );
        let (valid, complete, verification) = verdict(&fixture, &receipts(&fixture)[0]);
        assert!(valid && !complete, "{what}: {verification}");
        assert_eq!(verification["revocations"][0]["outcome"], "expired");
        let why = &events(&fixture, "revocation_closed")[0]["detail"];
        let error = closed["revocation"]["error"].as_str().unwrap();
        assert!(why.as_str().unwrap().contains(error), "{what}: {why}");
    }
}

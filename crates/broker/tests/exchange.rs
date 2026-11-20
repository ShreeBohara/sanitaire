//! RFC 8693 token exchange against the mock backends and a real guard session: a delegation token
//! buys a credential for its current actor, recorded with the chain as an `act` claim in the grant
//! and in OpenBao's token metadata; the gate and the token both have to allow it.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod support;

use sanitaire_broker::{
    Broker, IssueRequest,
    exchange::{ACCESS_TOKEN_TYPE, DELEGATION_TOKEN_TYPE, ExchangeRequest, GRANT_TYPE},
    store::Grant,
};
use sanitaire_guard::session::State;
use serde_json::json;
use support::Fixture;

const SESSION: &str = "9e3b7c1d-2a4f-4b6e-8c0d-1f3a5b7c9d2e";

fn main_agent() -> String {
    format!("agent://claude-code/{SESSION}")
}

fn broker(fixture: &Fixture) -> Broker {
    Broker::open(&fixture.env).unwrap().expect("broker.toml")
}

/// The delegation token the guard recorded for an agent of the session.
fn token_of(fixture: &Fixture, agent: &str) -> String {
    let state: State = fixture.env.store().peek(SESSION).unwrap().unwrap();
    state.agents[agent]
        .delegation
        .as_ref()
        .unwrap()
        .token
        .clone()
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn request(token: &str, credential: &str) -> ExchangeRequest {
    ExchangeRequest::from_form(&format!(
        "grant_type={}&subject_token={}&subject_token_type={}&resource={}",
        encode(GRANT_TYPE),
        encode(token),
        encode(DELEGATION_TOKEN_TYPE),
        encode(&format!("credential://broker/{credential}")),
    ))
    .unwrap()
}

fn grant(fixture: &Fixture, id: &str) -> Grant {
    serde_json::from_slice(
        &std::fs::read(fixture.env.state.join(format!("broker/grants/{id}.json"))).unwrap(),
    )
    .unwrap()
}

#[test]
fn a_subagents_token_buys_it_a_credential_that_records_who_acts_for_whom() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let started = fixture.hook(
        SESSION,
        "SubagentStart",
        &json!({ "agent_id": "a1", "agent_type": "Explore" }),
    );
    assert_eq!(started.exit_code, 0, "{started:?}");
    let subagent = format!("{}/a1", main_agent());
    let token = token_of(&fixture, &subagent);

    let response = broker(&fixture)
        .exchange(SESSION, &request(&token, "reports"))
        .unwrap();
    assert_eq!(response.issued_token_type, ACCESS_TOKEN_TYPE);
    assert_eq!(response.token_type, "Bearer");
    assert!(
        response
            .expires_in
            .is_some_and(|secs| secs > 800 && secs <= 900)
    );
    let issued = grant(&fixture, &response.sanitaire_grant);
    assert_eq!(issued.holder, subagent);
    assert_eq!(issued.principal.as_deref(), Some("principal://local-user"));
    let act = json!({ "sub": subagent, "act": { "sub": main_agent() } });
    assert_eq!(
        serde_json::to_value(issued.act.as_ref().unwrap()).unwrap(),
        act
    );

    // OpenBao keeps the chain in the token's own metadata.
    let created = fixture
        .bao
        .server
        .requests()
        .into_iter()
        .find(|request| request.method == "POST" && request.path.contains("auth/token/create"))
        .unwrap();
    let meta = &created.json()["meta"];
    assert_eq!(meta["sanitaire_grant"], response.sanitaire_grant);
    assert_eq!(meta["sanitaire_principal"], "principal://local-user");
    let recorded: serde_json::Value =
        serde_json::from_str(meta["sanitaire_act"].as_str().unwrap()).unwrap();
    assert_eq!(recorded, act);

    // A credential issued without a token still records the holder's delegation.
    let direct = broker(&fixture)
        .issue(&IssueRequest {
            credential: "shop-read".to_owned(),
            session: SESSION.to_owned(),
            holder: None,
            parent: None,
            delegation: None,
        })
        .unwrap();
    assert_eq!(
        serde_json::to_value(direct.grant.act.unwrap()).unwrap(),
        json!({ "sub": main_agent() })
    );
}

#[test]
fn the_token_and_the_gate_must_both_allow_the_exchange() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let broker = broker(&fixture);
    let token = token_of(&fixture, &main_agent());

    let code = |request: &ExchangeRequest| broker.exchange(SESSION, request).unwrap_err().error;
    assert_eq!(code(&request("not a token", "reports")), "invalid_request");
    assert_eq!(code(&request(&token, "nonexistent")), "invalid_target");
    // A token from another session's agent is not an agent of this one.
    let other = "1a2b3c4d-0000-4000-8000-000000000000";
    fixture.start(other);
    let foreign: State = fixture.env.store().peek(other).unwrap().unwrap();
    let foreign = foreign.agents[&format!("agent://claude-code/{other}")]
        .delegation
        .as_ref()
        .unwrap()
        .token
        .clone();
    let error = broker
        .exchange(SESSION, &request(&foreign, "reports"))
        .unwrap_err();
    assert_eq!(error.error, "invalid_request", "{error}");

    // Once the session reads a web page, the gate refuses, whatever the token says.
    fixture.read_web(SESSION);
    let error = broker
        .exchange(SESSION, &request(&token, "reports"))
        .unwrap_err();
    assert_eq!(error.error, "invalid_request", "{error}");
    assert!(error.error_description.contains("gate refuses"), "{error}");
    assert_eq!(fixture.bao.live_tokens(), 0);
}

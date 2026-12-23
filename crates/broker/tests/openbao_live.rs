//! The broker against a real OpenBao server, when one is given:
//!
//! ```bash
//! docker run --rm -d --name bao -p 127.0.0.1:18200:8200 openbao/openbao server -dev \
//!     -dev-root-token-id=dev-root -dev-listen-address=0.0.0.0:8200
//! SANITAIRE_TEST_OPENBAO_ADDR=http://127.0.0.1:18200 SANITAIRE_TEST_OPENBAO_ROOT_TOKEN=dev-root \
//!     cargo test -p sanitaire-broker --test openbao_live
//! ```
//!
//! With the root token it sets up what `docs/authority.md` tells an operator to: a token role
//! whose `allowed_policies` bound what can be minted, and a broker token that can only mint
//! through the role and revoke or look up by accessor. Everything after that runs with the
//! broker's token. Without the variables the test does nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod support;

use sanitaire_broker::{Broker, IssueRequest, http::Http, receipt};
use serde_json::json;
use support::Fixture;

const SESSION: &str = "0d4f7e21-3c9a-4b5e-8f1d-6a2c9e7b3f10";

#[test]
fn issue_expose_revoke_and_verify_against_openbao() {
    let (Ok(address), Ok(root)) = (
        std::env::var("SANITAIRE_TEST_OPENBAO_ADDR"),
        std::env::var("SANITAIRE_TEST_OPENBAO_ROOT_TOKEN"),
    ) else {
        eprintln!("SANITAIRE_TEST_OPENBAO_ADDR is not set: skipping the live OpenBao test");
        return;
    };
    let http = Http::new(None).unwrap();
    let admin = |method: &str, path: &str, body: serde_json::Value| {
        let response = http
            .send(
                method,
                &format!("{address}/v1/{path}"),
                &[("X-Vault-Token", root.as_str())],
                Some(&body),
                None,
            )
            .unwrap();
        assert!(response.status < 300, "{path}: {}", response.summary());
        response.json()
    };
    admin(
        "PUT",
        "sys/policies/acl/sanitaire-test-reports",
        json!({ "policy": "path \"secret/data/reports/*\" { capabilities = [\"read\"] }" }),
    );
    admin(
        "PUT",
        "sys/policies/acl/sanitaire-test-broker",
        json!({ "policy": concat!(
            "path \"auth/token/create/sanitaire-test\" { capabilities = [\"create\", \"update\"] }\n",
            "path \"auth/token/revoke-accessor\" { capabilities = [\"update\"] }\n",
            "path \"auth/token/lookup-accessor\" { capabilities = [\"update\"] }\n",
        ) }),
    );
    admin(
        "POST",
        "auth/token/roles/sanitaire-test",
        json!({ "allowed_policies": ["sanitaire-test-reports"], "renewable": true, "token_explicit_max_ttl": "1h" }),
    );
    let broker_token = admin(
        "POST",
        "auth/token/create",
        json!({ "policies": ["sanitaire-test-broker"], "ttl": "1h", "no_parent": true }),
    )["auth"]["client_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let fixture = Fixture::with_extra(&format!(
        r#"
[backends.live]
kind = "openbao"
address = "{address}"
token_file = "~/.sanitaire/broker/live.token"
role = "sanitaire-test"

[credentials.live-reports]
backend = "live"
policies = ["sanitaire-test-reports"]
ttl = "10m"

[credentials.live-other]
backend = "live"
policies = ["sanitaire-test-other"]
"#
    ));
    let token_file = fixture.env.state.join("broker/live.token");
    std::fs::write(&token_file, &broker_token).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    fixture.start(SESSION);
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    let request = |parent: Option<&str>| IssueRequest {
        credential: "live-reports".to_owned(),
        session: SESSION.to_owned(),
        holder: None,
        parent: parent.map(str::to_owned),
        delegation: None,
    };
    let parent = broker.issue(&request(None)).unwrap();
    let child = broker.issue(&request(Some(&parent.grant.id))).unwrap();
    // The minted tokens work: each can look itself up.
    let lookup_self = |token: &str| {
        http.send(
            "GET",
            &format!("{address}/v1/auth/token/lookup-self"),
            &[("X-Vault-Token", token)],
            None,
            None,
        )
        .unwrap()
        .status
    };
    assert_eq!(lookup_self(&parent.secret), 200);
    assert_eq!(lookup_self(&child.secret), 200);
    // OpenBao keeps on whose behalf each token was issued, and through which agents, in the
    // token's own metadata (§5.5).
    let looked_up = admin(
        "POST",
        "auth/token/lookup-accessor",
        json!({ "accessor": parent.grant.handle["accessor"] }),
    );
    let meta = &looked_up["data"]["meta"];
    assert_eq!(meta["sanitaire_grant"], parent.grant.id.as_str());
    assert_eq!(meta["sanitaire_principal"], "principal://local-user");
    let act: serde_json::Value =
        serde_json::from_str(meta["sanitaire_act"].as_str().unwrap()).unwrap();
    assert_eq!(
        act,
        json!({ "sub": format!("agent://claude-code/{SESSION}") })
    );
    // A policy outside the role's allow-list is refused by OpenBao itself, whatever the broker's
    // configuration says.
    admin(
        "PUT",
        "sys/policies/acl/sanitaire-test-other",
        json!({ "policy": "path \"secret/*\" { capabilities = [\"read\"] }" }),
    );
    let refused = broker
        .issue(&IssueRequest {
            credential: "live-other".to_owned(),
            ..request(None)
        })
        .unwrap_err();
    assert!(
        refused.contains("OpenBao refused to create the token"),
        "{refused}"
    );

    fixture.read_web(SESSION);
    let store = broker.store();
    for grant in [&parent.grant, &child.grant] {
        let grant = store.grant(&grant.id).unwrap().unwrap();
        assert!(grant.verified(), "{grant:?}");
    }
    // Proven from the credentials' side too: both are refused now.
    assert_eq!(lookup_self(&parent.secret), 403);
    assert_eq!(lookup_self(&child.secret), 403);
    let key = fixture.checkpoint_key(SESSION);
    let path = std::fs::read_dir(fixture.env.state.join("broker/receipts"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bundle: receipt::Bundle = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let verification = receipt::verify(&bundle, Some(&key));
    assert!(verification.complete(), "{verification:?}");
    // The fence asked for the parent first and the child through its closure (§8.2).
    assert_eq!(verification.revocations.len(), 2);
    assert_eq!(verification.revocations[0].credential, parent.grant.node);
    assert_eq!(
        verification.revocations[1].derived_from.as_deref(),
        Some(parent.grant.node.as_str())
    );
}

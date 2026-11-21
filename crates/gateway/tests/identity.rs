//! SPIFFE identities: X.509-SVIDs and JWT-SVIDs verify only against the bundle of the trust domain
//! they name, and anything that is not an SVID is refused with a reason.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::pki::{Authority, now_secs};
use rcgen::{BasicConstraints, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose, SanType};
use rustls_pki_types::{UnixTime, pem::PemObject as _};
use sanitaire_gateway::identity::{Bundle, TrustBundles, svid_id};
use serde_json::json;

const AUDIENCE: &str = "spiffe://example.org/sanitaire/gateway";

fn bundles(authorities: &[&Authority]) -> (TrustBundles, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut bundles = TrustBundles::default();
    for authority in authorities {
        let mut bundle = Bundle::default();
        bundle
            .add_jwks(&authority.write_bundle(dir.path()))
            .unwrap();
        bundles.insert(authority.domain.clone(), bundle);
    }
    (bundles, dir)
}

fn algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

fn verify(bundles: &TrustBundles, svid: &common::pki::Svid) -> Result<String, String> {
    bundles.verify_x509(
        &svid.chain[0],
        &svid.chain[1..],
        UnixTime::now(),
        &algorithms(),
    )
}

#[test]
fn an_x509_svid_verifies_only_against_its_own_trust_domain() {
    let example = Authority::new("example.org");
    let partner = Authority::new("partner.net");
    let (trusted, _dir) = bundles(&[&example, &partner]);
    let agent = example.svid("spiffe://example.org/agent/planner");
    assert_eq!(
        verify(&trusted, &agent).unwrap(),
        "spiffe://example.org/agent/planner"
    );

    // example.org's authority cannot vouch for an identity in partner.net.
    let forged = example.svid("spiffe://partner.net/agent/coder");
    let error = verify(&trusted, &forged).unwrap_err();
    assert!(error.contains("does not verify"), "{error}");

    // A trust domain nobody configured is not trusted.
    let stranger = Authority::new("elsewhere.net");
    let error = verify(&trusted, &stranger.svid("spiffe://elsewhere.net/agent/x")).unwrap_err();
    assert!(error.contains("not trusted"), "{error}");
}

#[test]
fn certificates_that_are_not_x509_svids_are_refused() {
    let example = Authority::new("example.org");
    let (trusted, _dir) = bundles(&[&example]);
    let cases: Vec<(&str, common::pki::Svid)> = vec![
        (
            "authority",
            example.issue("spiffe://example.org/agent/a", |params| {
                params.subject_alt_names = vec![SanType::URI(
                    "spiffe://example.org/agent/a".try_into().unwrap(),
                )];
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            }),
        ),
        (
            "exactly one URI",
            example.issue("spiffe://example.org/agent/a", |params| {
                params.subject_alt_names = vec![
                    SanType::URI("spiffe://example.org/agent/a".try_into().unwrap()),
                    SanType::URI("spiffe://example.org/agent/b".try_into().unwrap()),
                ];
            }),
        ),
        (
            "exactly one URI",
            example.issue("spiffe://example.org/agent/a", |params| {
                params.subject_alt_names =
                    vec![SanType::DnsName("a.example.org".try_into().unwrap())];
            }),
        ),
        (
            "must not sign certificates",
            example.issue("spiffe://example.org/agent/a", |params| {
                params.subject_alt_names = vec![SanType::URI(
                    "spiffe://example.org/agent/a".try_into().unwrap(),
                )];
                params.key_usages = vec![
                    KeyUsagePurpose::DigitalSignature,
                    KeyUsagePurpose::KeyCertSign,
                ];
            }),
        ),
        (
            "key usage",
            example.issue("spiffe://example.org/agent/a", |params| {
                params.subject_alt_names = vec![SanType::URI(
                    "spiffe://example.org/agent/a".try_into().unwrap(),
                )];
                params.key_usages = Vec::new();
            }),
        ),
        (
            "names a trust domain",
            example.issue("spiffe://example.org", |params| {
                params.subject_alt_names =
                    vec![SanType::URI("spiffe://example.org".try_into().unwrap())];
            }),
        ),
        (
            "not a SPIFFE ID",
            example.issue("https://example.org/agent", |params| {
                params.subject_alt_names = vec![SanType::URI(
                    "https://example.org/agent".try_into().unwrap(),
                )];
            }),
        ),
        (
            "not a valid SPIFFE ID",
            example.issue("spiffe://Example.org/agent", |params| {
                params.subject_alt_names = vec![SanType::URI(
                    "spiffe://Example.org/agent".try_into().unwrap(),
                )];
            }),
        ),
        (
            "does not verify",
            example.issue("spiffe://example.org/agent/a", |params| {
                params.subject_alt_names = vec![SanType::URI(
                    "spiffe://example.org/agent/a".try_into().unwrap(),
                )];
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            }),
        ),
        (
            "does not verify",
            example.issue("spiffe://example.org/agent/a", |params| {
                params.subject_alt_names = vec![SanType::URI(
                    "spiffe://example.org/agent/a".try_into().unwrap(),
                )];
                params.not_before = rcgen::date_time_ymd(2020, 1, 1);
                params.not_after = rcgen::date_time_ymd(2021, 1, 1);
            }),
        ),
    ];
    for (expected, svid) in cases {
        let error = verify(&trusted, &svid).unwrap_err();
        assert!(error.contains(expected), "expected {expected:?}: {error}");
    }
    // svid_id reads the identity without verifying the chain.
    let agent = example.svid("spiffe://example.org/agent/a");
    assert_eq!(
        svid_id(&agent.chain[0]).unwrap(),
        "spiffe://example.org/agent/a"
    );
}

#[test]
fn a_pem_bundle_works_like_a_spiffe_bundle() {
    let example = Authority::new("example.org");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("roots.pem");
    std::fs::write(&path, example.cert_pem()).unwrap();
    let mut bundle = Bundle::default();
    bundle.add_x509_pem(&path).unwrap();
    let mut trusted = TrustBundles::default();
    trusted.insert("example.org".to_owned(), bundle);
    let agent = example.svid("spiffe://example.org/agent/a");
    assert_eq!(
        verify(&trusted, &agent).unwrap(),
        "spiffe://example.org/agent/a"
    );
    // Without JWT keys, no JWT-SVID verifies.
    let token = example.jwt_svid("spiffe://example.org/agent/a", AUDIENCE, now_secs());
    assert!(
        trusted
            .verify_jwt(&token, &[AUDIENCE.to_owned()], now_secs())
            .is_err()
    );
    std::fs::write(&path, "no certificates here").unwrap();
    assert!(Bundle::default().add_x509_pem(&path).is_err());
}

#[test]
fn a_jwt_svid_verifies_for_its_audience_and_trust_domain() {
    let example = Authority::new("example.org");
    let partner = Authority::new("partner.net");
    let (trusted, _dir) = bundles(&[&example, &partner]);
    let audiences = [AUDIENCE.to_owned()];
    let now = now_secs();
    let id = "spiffe://example.org/agent/planner";
    let good = example.jwt_svid(id, AUDIENCE, now);
    assert_eq!(trusted.verify_jwt(&good, &audiences, now).unwrap(), id);
    // A single-string audience is fine too.
    let single = example.sign(&json!({"sub": id, "aud": AUDIENCE, "exp": now + 60}));
    assert_eq!(trusted.verify_jwt(&single, &audiences, now).unwrap(), id);

    let cases = [
        (
            example.jwt_svid(id, "spiffe://example.org/other", now),
            "another audience",
        ),
        (example.jwt_svid(id, AUDIENCE, now - 1000), "expired"),
        (
            example.sign(&json!({"sub": id, "aud": AUDIENCE})),
            "no expiry",
        ),
        (
            example.sign(&json!({"sub": id, "exp": now + 60})),
            "no audience",
        ),
        (
            example.sign(&json!({"aud": AUDIENCE, "exp": now + 60})),
            "no subject",
        ),
        (
            example.sign(&json!({"sub": id, "aud": AUDIENCE, "exp": now + 600, "nbf": now + 300})),
            "not valid yet",
        ),
        // partner.net's key cannot sign for example.org.
        (partner.jwt_svid(id, AUDIENCE, now), "does not verify"),
        (
            example.jwt_svid("spiffe://elsewhere.net/agent/x", AUDIENCE, now),
            "not trusted",
        ),
        (
            example.jwt_svid("spiffe://example.org", AUDIENCE, now),
            "names a trust domain",
        ),
        (
            example.jwt_svid("https://example.org/a", AUDIENCE, now),
            "not a SPIFFE ID",
        ),
        (
            example.sign_with_header(
                &json!({"alg": "ES256", "kid": "another-key"}),
                &json!({"sub": id, "aud": AUDIENCE, "exp": now + 60}),
            ),
            "does not verify",
        ),
        (
            example.sign_with_header(
                &json!({"alg": "ES256", "typ": "at+jwt"}),
                &json!({"sub": id, "aud": AUDIENCE, "exp": now + 60}),
            ),
            "typ",
        ),
        (
            example.sign_with_header(
                &json!({"alg": "ES256", "crit": ["b64"]}),
                &json!({"sub": id, "aud": AUDIENCE, "exp": now + 60}),
            ),
            "critical",
        ),
        (
            example.sign_with_header(
                &json!({"alg": "HS256"}),
                &json!({"sub": id, "aud": AUDIENCE, "exp": now + 60}),
            ),
            "not allowed",
        ),
        ("e30.e30.".to_owned(), "not allowed"),
        ("not.a.jwt.really".to_owned(), "compact form"),
        ("a".repeat(20_000), "too long"),
    ];
    for (token, expected) in cases {
        let error = trusted.verify_jwt(&token, &audiences, now).unwrap_err();
        assert!(error.contains(expected), "expected {expected:?}: {error}");
    }

    // A token whose claims were changed after signing does not verify.
    let mut parts: Vec<String> = good.split('.').map(str::to_owned).collect();
    parts[1] = sanitaire_broker::jwt::encode(
        json!({"sub": "spiffe://example.org/agent/admin", "aud": [AUDIENCE], "exp": now + 300})
            .to_string()
            .as_bytes(),
    );
    let error = trusted
        .verify_jwt(&parts.join("."), &audiences, now)
        .unwrap_err();
    assert!(error.contains("does not verify"), "{error}");
}

#[test]
fn rs256_jwt_svids_verify_with_rsa_keys() {
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
    let pem = std::fs::read("../broker/tests/fixtures/github-app-test-key.pem").unwrap();
    let der = rustls_pki_types::PrivateKeyDer::from_pem_slice(&pem).unwrap();
    let pair = RsaKeyPair::from_der(der.secret_der())
        .or_else(|_| RsaKeyPair::from_pkcs8(der.secret_der()))
        .unwrap();
    let public: ring::rsa::PublicKeyComponents<Vec<u8>> = pair.public().into();
    let (modulus, exponent) = (&public.n, &public.e);
    let encode = sanitaire_broker::jwt::encode;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("jwks.json");
    std::fs::write(
        &path,
        json!({"keys": [{"kty": "RSA", "n": encode(modulus), "e": encode(exponent), "kid": "r1"}]})
            .to_string(),
    )
    .unwrap();
    let mut bundle = Bundle::default();
    bundle.add_jwks(&path).unwrap();
    let mut trusted = TrustBundles::default();
    trusted.insert("example.org".to_owned(), bundle);
    let now = now_secs();
    let input = format!(
        "{}.{}",
        encode(br#"{"alg":"RS256","kid":"r1"}"#),
        encode(
            json!({"sub": "spiffe://example.org/agent/a", "aud": AUDIENCE, "exp": now + 60})
                .to_string()
                .as_bytes()
        )
    );
    let mut signature = vec![0; pair.public().modulus_len()];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .unwrap();
    let token = format!("{input}.{}", encode(&signature));
    assert_eq!(
        trusted
            .verify_jwt(&token, &[AUDIENCE.to_owned()], now)
            .unwrap(),
        "spiffe://example.org/agent/a"
    );
    // The same key cannot be used with an ECDSA algorithm.
    let confused = format!(
        "{}.{}",
        encode(br#"{"alg":"ES256","kid":"r1"}"#),
        token.split_once('.').unwrap().1
    );
    assert!(
        trusted
            .verify_jwt(&confused, &[AUDIENCE.to_owned()], now)
            .is_err()
    );
}

//! A trust domain's authority, the X.509-SVIDs it issues, and JWT-SVIDs signed with its keys.

use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sanitaire_broker::jwt::encode;
use serde_json::{Value, json};

/// A trust domain's X.509 authority and JWT-SVID signing key.
pub(crate) struct Authority {
    pub(crate) domain: String,
    params: CertificateParams,
    key: KeyPair,
    pub(crate) cert: CertificateDer<'static>,
    jwt: EcdsaKeyPair,
    pub(crate) kid: String,
}

/// An X.509-SVID and its key.
pub(crate) struct Svid {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    pub(crate) cert_pem: String,
    pub(crate) key_pem: String,
}

impl Authority {
    pub(crate) fn new(domain: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, format!("{domain} authority"));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.subject_alt_names = vec![SanType::URI(
            format!("spiffe://{domain}").try_into().unwrap(),
        )];
        let cert = params.self_signed(&key).unwrap().der().clone();
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let jwt = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Self {
            domain: domain.to_owned(),
            params,
            key,
            cert,
            jwt,
            kid: format!("{domain}-key-1"),
        }
    }

    /// An X.509-SVID for `id`, as a SPIFFE workload certificate.
    pub(crate) fn svid(&self, id: &str) -> Svid {
        self.issue(id, |params| {
            params.subject_alt_names = vec![SanType::URI(id.try_into().unwrap())];
        })
    }

    /// A certificate for `id` with its parameters adjusted by `adjust`.
    pub(crate) fn issue(&self, id: &str, adjust: impl FnOnce(&mut CertificateParams)) -> Svid {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, id);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        adjust(&mut params);
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        Svid {
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    /// The authority's certificate, PEM.
    pub(crate) fn cert_pem(&self) -> String {
        let body = base64_lines(&self.cert);
        format!("-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n")
    }

    /// A SPIFFE bundle in JWKS form: the X.509 authority and the JWT-SVID key.
    pub(crate) fn spiffe_bundle(&self) -> Value {
        use base64::Engine as _;
        json!({
            "spiffe_sequence": 1,
            "keys": [
                {
                    "use": "x509-svid",
                    "kty": "EC",
                    "x5c": [base64::engine::general_purpose::STANDARD.encode(self.cert.as_ref())],
                },
                self.jwk(),
            ],
        })
    }

    /// The JWT-SVID verification key as a JWK.
    pub(crate) fn jwk(&self) -> Value {
        let point = self.jwt.public_key().as_ref();
        json!({
            "use": "jwt-svid",
            "kty": "EC",
            "crv": "P-256",
            "kid": self.kid,
            "x": encode(&point[1..33]),
            "y": encode(&point[33..65]),
        })
    }

    /// Writes the bundle and returns its path.
    pub(crate) fn write_bundle(&self, dir: &Path) -> std::path::PathBuf {
        let path = dir.join(format!("{}.bundle.json", self.domain));
        std::fs::write(&path, self.spiffe_bundle().to_string()).unwrap();
        path
    }

    /// A JWT-SVID with these claims, signed ES256 with this authority's key.
    pub(crate) fn sign(&self, claims: &Value) -> String {
        self.sign_with_header(
            &json!({"alg": "ES256", "kid": self.kid, "typ": "JWT"}),
            claims,
        )
    }

    /// A JWS with this header and these claims, signed ES256 with this authority's key.
    pub(crate) fn sign_with_header(&self, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            encode(header.to_string().as_bytes()),
            encode(claims.to_string().as_bytes())
        );
        let signature = self
            .jwt
            .sign(&SystemRandom::new(), input.as_bytes())
            .unwrap();
        format!("{input}.{}", encode(signature.as_ref()))
    }

    /// A JWT-SVID for `id` meant for `audience`, valid for five minutes from `now`.
    pub(crate) fn jwt_svid(&self, id: &str, audience: &str, now: u64) -> String {
        self.sign(&json!({"sub": id, "aud": [audience], "exp": now + 300, "iat": now}))
    }
}

fn base64_lines(der: &[u8]) -> String {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::new();
    for chunk in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

//! Who is calling (SPIFFE): an X.509-SVID presented over mutual TLS, or a JWT-SVID presented as a
//! bearer token. Each is verified against the bundle of the trust domain its SPIFFE ID names and
//! no other, as the SPIFFE X.509-SVID and JWT-SVID specifications require: a certificate authority
//! of one trust domain cannot vouch for an identity in another.

use std::{collections::BTreeMap, fmt, fs, path::Path, sync::Arc};

use base64::Engine as _;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use rustls::{
    DigitallySignedStruct, DistinguishedName, SignatureScheme,
    client::danger::HandshakeSignatureValid,
    crypto::WebPkiSupportedAlgorithms,
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime, pem::PemObject as _};
use sanitaire_broker::jwt;
use sanitaire_kernel::spiffe;
use serde_json::Value;
use x509_parser::{certificate::X509Certificate, extensions::GeneralName, prelude::FromDer as _};

/// The longest bearer token accepted, in bytes.
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// How far a JWT-SVID's `exp` and `nbf` may be off, in seconds: clock skew between hosts.
pub const LEEWAY_SECS: u64 = 30;

/// How a caller proved its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// An X.509-SVID over mutual TLS.
    X509,
    /// A JWT-SVID as a bearer token.
    Jwt,
}

impl fmt::Display for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::X509 => "X.509-SVID",
            Self::Jwt => "JWT-SVID",
        })
    }
}

/// A verified caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// Its SPIFFE ID.
    pub id: String,
    /// How it proved it.
    pub proof: Proof,
}

/// A JWT-SVID signing key from a trust domain's bundle.
#[derive(Clone)]
struct Jwk {
    kid: Option<String>,
    key: JwkKey,
}

#[derive(Clone)]
enum JwkKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    P256(Vec<u8>),
    P384(Vec<u8>),
}

impl fmt::Debug for Jwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.key {
            JwkKey::Rsa { .. } => "RSA",
            JwkKey::P256(_) => "P-256",
            JwkKey::P384(_) => "P-384",
        };
        f.debug_struct("Jwk")
            .field("kid", &self.kid)
            .field("kind", &kind)
            .finish()
    }
}

impl Jwk {
    fn parse(key: &Value) -> Result<Self, String> {
        let field = |name: &str| {
            key[name]
                .as_str()
                .ok_or_else(|| format!("a JWK lacks {name}"))
                .and_then(jwt::decode)
        };
        let kid = key["kid"].as_str().map(str::to_owned);
        let key = match key["kty"].as_str() {
            Some("RSA") => JwkKey::Rsa {
                n: field("n")?,
                e: field("e")?,
            },
            Some("EC") => {
                let (x, y) = (field("x")?, field("y")?);
                let size = match key["crv"].as_str() {
                    Some("P-256") => 32,
                    Some("P-384") => 48,
                    other => return Err(format!("unsupported curve {other:?}")),
                };
                if x.len() != size || y.len() != size {
                    return Err("a JWK's coordinates have the wrong length".to_owned());
                }
                let point = [&[4u8][..], &x, &y].concat();
                if size == 32 {
                    JwkKey::P256(point)
                } else {
                    JwkKey::P384(point)
                }
            }
            other => return Err(format!("unsupported key type {other:?}")),
        };
        Ok(Self { kid, key })
    }

    fn verify(&self, alg: &str, message: &[u8], sig: &[u8]) -> Result<(), String> {
        let rsa = |algorithm: &'static signature::RsaParameters, n: &[u8], e: &[u8]| {
            RsaPublicKeyComponents { n, e }
                .verify(algorithm, message, sig)
                .map_err(|_| "bad signature".to_owned())
        };
        let ec = |algorithm: &'static signature::EcdsaVerificationAlgorithm, point: &[u8]| {
            UnparsedPublicKey::new(algorithm, point)
                .verify(message, sig)
                .map_err(|_| "bad signature".to_owned())
        };
        match (alg, &self.key) {
            ("RS256", JwkKey::Rsa { n, e }) => rsa(&signature::RSA_PKCS1_2048_8192_SHA256, n, e),
            ("RS384", JwkKey::Rsa { n, e }) => rsa(&signature::RSA_PKCS1_2048_8192_SHA384, n, e),
            ("RS512", JwkKey::Rsa { n, e }) => rsa(&signature::RSA_PKCS1_2048_8192_SHA512, n, e),
            ("PS256", JwkKey::Rsa { n, e }) => rsa(&signature::RSA_PSS_2048_8192_SHA256, n, e),
            ("PS384", JwkKey::Rsa { n, e }) => rsa(&signature::RSA_PSS_2048_8192_SHA384, n, e),
            ("PS512", JwkKey::Rsa { n, e }) => rsa(&signature::RSA_PSS_2048_8192_SHA512, n, e),
            ("ES256", JwkKey::P256(point)) => ec(&signature::ECDSA_P256_SHA256_FIXED, point),
            ("ES384", JwkKey::P384(point)) => ec(&signature::ECDSA_P384_SHA384_FIXED, point),
            _ => Err(format!("{alg} does not fit the key")),
        }
    }
}

/// What one trust domain vouches with.
#[derive(Debug, Default)]
pub struct Bundle {
    roots: Vec<TrustAnchor<'static>>,
    jwt_keys: Vec<Jwk>,
}

impl Bundle {
    /// Adds the X.509 authorities in a PEM file.
    ///
    /// # Errors
    /// Fails if the file cannot be read or holds a certificate that cannot be an authority.
    pub fn add_x509_pem(&mut self, path: &Path) -> Result<(), String> {
        let pem = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut found = 0;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|error| format!("{}: {error}", path.display()))?;
            self.add_root(&cert)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            found += 1;
        }
        if found == 0 {
            return Err(format!("{} holds no certificate", path.display()));
        }
        Ok(())
    }

    fn add_root(&mut self, cert: &CertificateDer<'_>) -> Result<(), String> {
        let anchor = webpki::anchor_from_trusted_cert(cert)
            .map_err(|error| format!("unusable authority: {error}"))?;
        self.roots.push(anchor.to_owned());
        Ok(())
    }

    /// Adds the keys of a JWKS, or of a SPIFFE bundle in JWKS form: keys whose `use` is
    /// `jwt-svid` (or absent) verify JWT-SVIDs, and keys whose `use` is `x509-svid` carry an
    /// authority in `x5c`.
    ///
    /// # Errors
    /// Fails if the file cannot be read, is not a JWKS, or holds a key that does not parse.
    pub fn add_jwks(&mut self, path: &Path) -> Result<(), String> {
        let text = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let jwks: Value = serde_json::from_slice(&text)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let keys = jwks["keys"]
            .as_array()
            .ok_or_else(|| format!("{} is not a JWKS: it has no keys", path.display()))?;
        for key in keys {
            match key["use"].as_str() {
                None | Some("jwt-svid") => self
                    .jwt_keys
                    .push(Jwk::parse(key).map_err(|error| format!("{}: {error}", path.display()))?),
                Some("x509-svid") => {
                    let der = key["x5c"][0]
                        .as_str()
                        .ok_or_else(|| format!("{}: an x509-svid key lacks x5c", path.display()))
                        .and_then(|text| {
                            base64::engine::general_purpose::STANDARD
                                .decode(text)
                                .map_err(|error| format!("{}: {error}", path.display()))
                        })?;
                    self.add_root(&CertificateDer::from(der))
                        .map_err(|error| format!("{}: {error}", path.display()))?;
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// Whether it vouches for anything.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty() && self.jwt_keys.is_empty()
    }
}

/// The bundles of every trusted trust domain.
#[derive(Debug, Default)]
pub struct TrustBundles {
    domains: BTreeMap<String, Bundle>,
}

impl TrustBundles {
    /// Trusts `domain` with `bundle`.
    pub fn insert(&mut self, domain: String, bundle: Bundle) {
        self.domains.insert(domain, bundle);
    }

    /// What a trust domain's bundle holds, for messages.
    #[must_use]
    pub fn summary(&self, domain: &str) -> String {
        self.domains.get(domain).map_or_else(
            || "no bundle".to_owned(),
            |bundle| {
                format!(
                    "{} X.509 authorities, {} JWT-SVID keys",
                    bundle.roots.len(),
                    bundle.jwt_keys.len()
                )
            },
        )
    }

    /// Whether any trust domain has X.509 authorities.
    #[must_use]
    pub fn has_x509(&self) -> bool {
        self.domains.values().any(|bundle| !bundle.roots.is_empty())
    }

    fn bundle_for(&self, id: &str) -> Result<&Bundle, String> {
        let parsed = spiffe::parse(id)?.ok_or_else(|| format!("{id} is not a SPIFFE ID"))?;
        if parsed.path.is_empty() {
            return Err(format!("{id} names a trust domain, not a workload"));
        }
        self.domains
            .get(parsed.trust_domain)
            .ok_or_else(|| format!("trust domain {} is not trusted", parsed.trust_domain))
    }

    /// Verifies an X.509-SVID chain and returns its SPIFFE ID.
    ///
    /// # Errors
    /// Fails, with the reason, if the leaf is not an X.509-SVID, its trust domain is not trusted,
    /// or the chain does not lead to one of that trust domain's authorities.
    pub fn verify_x509(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
        algorithms: &WebPkiSupportedAlgorithms,
    ) -> Result<String, String> {
        let id = svid_id(end_entity)?;
        let bundle = self.bundle_for(&id)?;
        if bundle.roots.is_empty() {
            return Err(format!("{id}'s trust domain has no X.509 authorities"));
        }
        let cert = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|error| format!("unusable certificate: {error}"))?;
        cert.verify_for_usage(
            algorithms.all,
            &bundle.roots,
            intermediates,
            now,
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|error| format!("{id}'s certificate does not verify: {error}"))?;
        Ok(id)
    }

    /// Verifies a JWT-SVID meant for one of `audiences` and returns its SPIFFE ID.
    ///
    /// # Errors
    /// Fails, with the reason, if the token is malformed, uses an algorithm outside the JWT-SVID
    /// set, does not verify with a key of its subject's trust domain, has expired, or is not
    /// meant for this audience.
    pub fn verify_jwt(
        &self,
        token: &str,
        audiences: &[String],
        now_secs: u64,
    ) -> Result<String, String> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err("the token is too long".to_owned());
        }
        let mut parts = token.split('.');
        let (Some(header64), Some(claims64), Some(signature64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("not a JWS in compact form".to_owned());
        };
        let json = |text: &str| -> Result<Value, String> {
            serde_json::from_slice(&jwt::decode(text)?).map_err(|error| error.to_string())
        };
        let header = json(header64)?;
        let claims = json(claims64)?;
        let alg = header["alg"].as_str().unwrap_or_default();
        if !matches!(
            alg,
            "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "PS256" | "PS384" | "PS512"
        ) {
            return Err(format!("algorithm {alg:?} is not allowed for JWT-SVIDs"));
        }
        if header
            .get("typ")
            .is_some_and(|typ| typ != "JWT" && typ != "JOSE")
        {
            return Err("the token's typ is neither JWT nor JOSE".to_owned());
        }
        if header.get("crit").is_some() {
            return Err("the token has critical header parameters".to_owned());
        }
        let subject = claims["sub"]
            .as_str()
            .ok_or("the token has no subject")?
            .to_owned();
        let bundle = self.bundle_for(&subject)?;
        let signature = jwt::decode(signature64)?;
        let signed = format!("{header64}.{claims64}");
        let kid = header["kid"].as_str();
        let verified = bundle
            .jwt_keys
            .iter()
            .filter(|key| kid.is_none_or(|kid| key.kid.as_deref() == Some(kid)))
            .any(|key| key.verify(alg, signed.as_bytes(), &signature).is_ok());
        if !verified {
            return Err(format!(
                "the token does not verify with a key of {subject}'s trust domain"
            ));
        }
        let audience_ok = match &claims["aud"] {
            Value::String(aud) => audiences.contains(aud),
            Value::Array(auds) => auds
                .iter()
                .filter_map(Value::as_str)
                .any(|aud| audiences.iter().any(|ours| ours == aud)),
            _ => return Err("the token has no audience".to_owned()),
        };
        if !audience_ok {
            return Err("the token is meant for another audience".to_owned());
        }
        let seconds = |claim: &Value| claim.as_f64().map(|value| value.max(0.0) as u64);
        let expires = seconds(&claims["exp"]).ok_or("the token has no expiry")?;
        if now_secs > expires.saturating_add(LEEWAY_SECS) {
            return Err("the token has expired".to_owned());
        }
        if let Some(not_before) = seconds(&claims["nbf"])
            && now_secs.saturating_add(LEEWAY_SECS) < not_before
        {
            return Err("the token is not valid yet".to_owned());
        }
        Ok(subject)
    }
}

/// The SPIFFE ID of an X.509-SVID leaf, once it has been checked to be one: a certificate that is
/// not an authority, may sign, may not sign certificates or revocation lists, and names exactly
/// one URI, a workload's SPIFFE ID.
///
/// # Errors
/// Fails, with the reason, if it is not an X.509-SVID leaf.
pub fn svid_id(der: &CertificateDer<'_>) -> Result<String, String> {
    let (rest, cert) = X509Certificate::from_der(der.as_ref())
        .map_err(|error| format!("unparseable certificate: {error}"))?;
    if !rest.is_empty() {
        return Err("trailing data after the certificate".to_owned());
    }
    let malformed = |error: x509_parser::error::X509Error| format!("malformed extension: {error}");
    if cert
        .basic_constraints()
        .map_err(malformed)?
        .is_some_and(|constraints| constraints.value.ca)
    {
        return Err("an authority's certificate is not an X.509-SVID".to_owned());
    }
    let usage = cert
        .key_usage()
        .map_err(malformed)?
        .ok_or("an X.509-SVID must state its key usage")?
        .value;
    if !usage.digital_signature() || usage.key_cert_sign() || usage.crl_sign() {
        return Err(
            "an X.509-SVID must allow digital signatures and must not sign certificates".to_owned(),
        );
    }
    let names = cert
        .subject_alternative_name()
        .map_err(malformed)?
        .ok_or("an X.509-SVID must name its SPIFFE ID")?;
    let uris: Vec<&str> = names
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        })
        .collect();
    let [id] = uris[..] else {
        return Err(format!(
            "an X.509-SVID names exactly one URI; this names {}",
            uris.len()
        ));
    };
    match spiffe::parse(id)? {
        Some(parsed) if !parsed.path.is_empty() => Ok(id.to_owned()),
        Some(_) => Err(format!("{id} names a trust domain, not a workload")),
        None => Err(format!("{id} is not a SPIFFE ID")),
    }
}

/// The TLS verifier for callers' X.509-SVIDs.
#[derive(Debug)]
pub struct SvidVerifier {
    bundles: Arc<TrustBundles>,
    algorithms: WebPkiSupportedAlgorithms,
    mandatory: bool,
}

impl SvidVerifier {
    /// A verifier that asks every client for an X.509-SVID, and requires one when `mandatory`.
    #[must_use]
    pub fn new(bundles: Arc<TrustBundles>, mandatory: bool) -> Self {
        Self {
            bundles,
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
            mandatory,
        }
    }
}

impl ClientCertVerifier for SvidVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.bundles
            .verify_x509(end_entity, intermediates, now, &self.algorithms)
            .map(|_| ClientCertVerified::assertion())
            .map_err(rustls::Error::General)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

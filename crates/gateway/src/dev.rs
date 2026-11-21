//! A development trust domain, for trying the gateway on one machine: an ES256 key that signs
//! JWT-SVIDs, and the JWKS bundle that verifies them.
//!
//! A real deployment gets SVIDs from SPIRE or another SPIFFE implementation, which attests a
//! workload before naming it. This key signs whatever identity it is asked to, so only a person
//! may use it: an agent that could name itself anew would leave its exposure behind with its old
//! name.
//!
//! ```text
//! $SANITAIRE_HOME/gateway/dev/<trust domain>/
//!   key.p8        the signing key, PKCS#8 (mode 0600)
//!   bundle.json   the JWKS to name in [trust_domains."<trust domain>"] jwt_bundle
//! ```

use std::{
    fs,
    path::{Path, PathBuf},
};

use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use sanitaire_broker::jwt;
use serde_json::json;

/// The longest a development JWT-SVID may last, in seconds.
pub const MAX_TTL_SECS: u64 = 7 * 24 * 3600;

/// A development trust domain's signing key.
pub struct DevIssuer {
    domain: String,
    dir: PathBuf,
    pair: EcdsaKeyPair,
    kid: String,
}

impl std::fmt::Debug for DevIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevIssuer")
            .field("domain", &self.domain)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl DevIssuer {
    /// Opens the trust domain's key under `home`, creating it and its bundle the first time.
    ///
    /// # Errors
    /// Fails if the trust domain name is invalid, or the key cannot be read or written.
    pub fn open(home: &Path, domain: &str) -> Result<Self, String> {
        match sanitaire_kernel::spiffe::parse(&format!("spiffe://{domain}")) {
            Ok(Some(parsed)) if parsed.path.is_empty() => {}
            _ => return Err(format!("{domain:?} is not a valid trust domain name")),
        }
        let dir = home.join("gateway").join("dev").join(domain);
        fs::create_dir_all(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        let key = dir.join("key.p8");
        let rng = SystemRandom::new();
        let pkcs8 = match fs::read(&key) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|_| "could not generate a key".to_owned())?;
                write_private(&key, document.as_ref())?;
                document.as_ref().to_vec()
            }
            Err(error) => return Err(format!("{}: {error}", key.display())),
        };
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
            .map_err(|_| format!("{} is not an ES256 key", key.display()))?;
        let point = pair.public_key().as_ref();
        let kid = sanitaire_kernel::evidence::sha256_hex(point)[..16].to_owned();
        let bundle = json!({
            "keys": [{
                "use": "jwt-svid",
                "kty": "EC",
                "crv": "P-256",
                "kid": kid,
                "x": jwt::encode(&point[1..33]),
                "y": jwt::encode(&point[33..65]),
            }],
        });
        fs::write(dir.join("bundle.json"), format!("{bundle:#}\n"))
            .map_err(|error| format!("{}: {error}", dir.display()))?;
        Ok(Self {
            domain: domain.to_owned(),
            dir,
            pair,
            kid,
        })
    }

    /// The JWKS bundle that verifies this trust domain's JWT-SVIDs.
    #[must_use]
    pub fn bundle(&self) -> PathBuf {
        self.dir.join("bundle.json")
    }

    /// A JWT-SVID for `id`, meant for `audience`, valid for `ttl_secs` from `now_secs`.
    ///
    /// # Errors
    /// Fails if `id` is not a workload in this trust domain, the lifetime is out of range, or
    /// signing fails.
    pub fn token(
        &self,
        id: &str,
        audience: &str,
        ttl_secs: u64,
        now_secs: u64,
    ) -> Result<String, String> {
        match sanitaire_kernel::spiffe::parse(id)? {
            Some(parsed) if parsed.trust_domain == self.domain && !parsed.path.is_empty() => {}
            _ => {
                return Err(format!(
                    "{id} is not a workload's SPIFFE ID in trust domain {}",
                    self.domain
                ));
            }
        }
        if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
            return Err("a development JWT-SVID lasts between a second and seven days".to_owned());
        }
        let header = json!({ "alg": "ES256", "kid": self.kid, "typ": "JWT" });
        let claims = json!({
            "sub": id,
            "aud": [audience],
            "iat": now_secs,
            "exp": now_secs + ttl_secs,
        });
        let input = format!(
            "{}.{}",
            jwt::encode(header.to_string().as_bytes()),
            jwt::encode(claims.to_string().as_bytes())
        );
        let signature = self
            .pair
            .sign(&SystemRandom::new(), input.as_bytes())
            .map_err(|_| "signing failed".to_owned())?;
        Ok(format!("{input}.{}", jwt::encode(signature.as_ref())))
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    std::io::Write::write_all(&mut file, bytes)
        .map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::identity::{Bundle, TrustBundles};

    #[test]
    fn its_tokens_verify_against_its_bundle_and_nothing_else() {
        let home = tempfile::tempdir().unwrap();
        let issuer = DevIssuer::open(home.path(), "dev.local").unwrap();
        let token = issuer
            .token(
                "spiffe://dev.local/agent/claude",
                "spiffe://dev.local/gateway",
                600,
                1_000,
            )
            .unwrap();
        let mut bundle = Bundle::default();
        bundle.add_jwks(&issuer.bundle()).unwrap();
        let mut trusted = TrustBundles::default();
        trusted.insert("dev.local".to_owned(), bundle);
        assert_eq!(
            trusted
                .verify_jwt(&token, &["spiffe://dev.local/gateway".to_owned()], 1_100)
                .unwrap(),
            "spiffe://dev.local/agent/claude"
        );
        // The same key comes back on the next open.
        let again = DevIssuer::open(home.path(), "dev.local").unwrap();
        assert_eq!(again.kid, issuer.kid);
        assert!(
            issuer
                .token("spiffe://other.example/agent/x", "a", 60, 0)
                .is_err()
        );
        assert!(issuer.token("spiffe://dev.local", "a", 60, 0).is_err());
        assert!(
            issuer
                .token("spiffe://dev.local/agent/x", "a", MAX_TTL_SECS + 1, 0)
                .is_err()
        );
        assert!(DevIssuer::open(home.path(), "Dev.Local").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(home.path().join("gateway/dev/dev.local/key.p8"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
    }
}

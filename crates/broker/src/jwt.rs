//! RS256 JSON Web Tokens, the way a GitHub App authenticates as itself.

use ring::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use serde_json::json;
use ureq::tls::PrivateKey;

/// A GitHub App's signing key.
#[derive(Debug)]
pub struct AppKey {
    pair: RsaKeyPair,
}

impl AppKey {
    /// Reads a PEM private key, PKCS#1 (`BEGIN RSA PRIVATE KEY`, what GitHub hands out) or
    /// PKCS#8.
    ///
    /// # Errors
    /// Fails if the PEM holds no RSA key ring accepts (2048 bits or more).
    pub fn from_pem(pem: &[u8]) -> Result<Self, String> {
        let key = PrivateKey::from_pem(pem).map_err(|error| error.to_string())?;
        // PKCS#1 DER does not parse as PKCS#8 and the other way round, so trying both is exact.
        let pair = RsaKeyPair::from_der(key.der())
            .or_else(|_| RsaKeyPair::from_pkcs8(key.der()))
            .map_err(|error| format!("unusable RSA key: {error}"))?;
        Ok(Self { pair })
    }

    /// The public key, as DER `RSAPublicKey`.
    #[must_use]
    pub fn public_der(&self) -> Vec<u8> {
        use ring::signature::KeyPair as _;
        self.pair.public_key().as_ref().to_vec()
    }

    /// A JWT for the App, valid from a minute ago (GitHub allows for clock drift) for nine
    /// minutes; GitHub refuses any that lasts longer than ten.
    ///
    /// # Errors
    /// Fails if signing fails.
    pub fn app_jwt(&self, issuer: &str, now_secs: u64) -> Result<String, String> {
        let header = encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = json!({
            "iat": now_secs.saturating_sub(60),
            "exp": now_secs + 540,
            "iss": issuer,
        });
        let input = format!("{header}.{}", encode(claims.to_string().as_bytes()));
        let mut signature = vec![0; self.pair.public().modulus_len()];
        self.pair
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut signature,
            )
            .map_err(|_| "signing the App JWT failed".to_owned())?;
        Ok(format!("{input}.{}", encode(&signature)))
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding (RFC 7515 §2).
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let take = chunk.len() + 1;
        for i in 0..take {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// Decodes base64url without padding.
///
/// # Errors
/// Fails on characters outside the alphabet or an impossible length.
pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    let value = |c: u8| {
        ALPHABET
            .iter()
            .position(|&a| a == c)
            .map(|position| position as u32)
            .ok_or_else(|| format!("{:?} is not base64url", char::from(c)))
    };
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err("impossible base64url length".to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= value(c)? << (18 - 6 * i);
        }
        let produced = chunk.len() - 1;
        for i in 0..produced {
            out.push(((n >> (16 - 8 * i)) & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn base64url_round_trips_rfc_4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain.as_bytes()), encoded);
            assert_eq!(decode(encoded).unwrap(), plain.as_bytes());
        }
        assert_eq!(encode(&[0xfb, 0xff]), "-_8");
        assert!(decode("Zm9v+").is_err());
        assert!(decode("Z").is_err());
    }
}

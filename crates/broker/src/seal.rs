//! Sealing the secrets the broker must keep: ChaCha20-Poly1305 under a key derived from the
//! guard's key seed, bound to the grant it belongs to.
//!
//! Only a backend that needs a credential to revoke or probe it has its secret kept (a GitHub
//! installation token can only be revoked with itself), and only until its revocation is
//! verified or it expires. Sealing protects copies of the store, such as backups and sync; a
//! process that can read the key seed can unseal, which is why agents must not read the state
//! directory (ADR-0015).

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use sanitaire_kernel::evidence;
use zeroize::Zeroizing;

/// Domain separation for the sealing key.
const PURPOSE: &str = "sanitaire/broker/seal/v1";

/// Seals and unseals secrets.
pub struct Sealer {
    key: LessSafeKey,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer")
    }
}

impl Sealer {
    /// A sealer keyed from the guard's 32-byte key seed, in hex.
    ///
    /// # Errors
    /// Fails if the seed is not 32 bytes of hex.
    pub fn from_seed(seed_hex: &str) -> Result<Self, String> {
        let seed: [u8; 32] = hex::decode(seed_hex.trim())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| "the key seed is not 32 bytes of hex".to_owned())?;
        let key = Zeroizing::new(evidence::derive_seed(&seed, PURPOSE));
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key.as_ref())
            .map_err(|_| "cannot build the sealing key".to_owned())?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
        })
    }

    /// Seals `secret` for the grant `grant`: hex of a random nonce, the ciphertext and its tag.
    ///
    /// # Errors
    /// Fails if no randomness is available.
    pub fn seal(&self, grant: &str, secret: &str) -> Result<String, String> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|error| error.to_string())?;
        let mut sealed = secret.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(grant.as_bytes()),
                &mut sealed,
            )
            .map_err(|_| "sealing failed".to_owned())?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&sealed);
        Ok(hex::encode(out))
    }

    /// Opens what [`Sealer::seal`] sealed for the same grant.
    ///
    /// # Errors
    /// Fails if the text is not hex, was sealed for another grant or under another key, or was
    /// altered.
    pub fn open(&self, grant: &str, sealed: &str) -> Result<Zeroizing<String>, String> {
        let bytes = hex::decode(sealed).map_err(|_| "the sealed secret is not hex".to_owned())?;
        if bytes.len() < NONCE_LEN + CHACHA20_POLY1305.tag_len() {
            return Err("the sealed secret is too short".to_owned());
        }
        let (nonce, rest) = bytes.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| "the sealed secret is too short".to_owned())?;
        let mut rest = Zeroizing::new(rest.to_vec());
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(grant.as_bytes()),
                &mut rest,
            )
            .map_err(|_| format!("the sealed secret of {grant} does not open"))?;
        String::from_utf8(plain.to_vec())
            .map(Zeroizing::new)
            .map_err(|_| "the sealed secret is not text".to_owned())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const SEED: &str = "0101010101010101010101010101010101010101010101010101010101010101";

    #[test]
    fn a_secret_opens_only_for_its_grant_and_key() {
        let sealer = Sealer::from_seed(SEED).unwrap();
        let sealed = sealer.seal("g-1", "ghs_example").unwrap();
        assert!(!sealed.contains(&hex::encode("ghs_example")));
        assert_eq!(sealer.open("g-1", &sealed).unwrap().as_str(), "ghs_example");
        assert!(sealer.open("g-2", &sealed).is_err());
        let other = Sealer::from_seed(&"02".repeat(32)).unwrap();
        assert!(other.open("g-1", &sealed).is_err());
        let mut tampered = sealed.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'0' { b'1' } else { b'0' };
        assert!(
            sealer
                .open("g-1", &String::from_utf8(tampered).unwrap())
                .is_err()
        );
        // Two seals of the same secret differ: the nonce is random.
        assert_ne!(
            sealer.seal("g-1", "x").unwrap(),
            sealer.seal("g-1", "x").unwrap()
        );
    }
}

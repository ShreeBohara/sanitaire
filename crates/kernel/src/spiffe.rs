//! SPIFFE IDs (§2.1): `spiffe://trust-domain/path`, validated as the SPIFFE ID specification
//! requires.
//!
//! A node identifier may use any scheme, but one that claims the `spiffe` scheme must be a valid
//! SPIFFE ID. Delegation tokens bind a delegator's trust domain to the kernel keys allowed to
//! co-sign for it (§5.5), so the trust domain must be read exactly the way every other SPIFFE
//! implementation reads it.

/// The longest SPIFFE ID, in bytes.
pub const MAX_ID_BYTES: usize = 2048;

/// The longest trust domain name, in bytes.
pub const MAX_TRUST_DOMAIN_BYTES: usize = 255;

/// A parsed SPIFFE ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpiffeId<'a> {
    /// The trust domain, e.g. `example.org`.
    pub trust_domain: &'a str,
    /// The path, empty or starting with `/`.
    pub path: &'a str,
}

/// Parses `id` if it claims to be a SPIFFE ID, in any letter case of the scheme.
///
/// Returns `Ok(None)` for identifiers with another scheme.
///
/// # Errors
/// Fails, with the reason, if `id` starts with `spiffe:` but is not a valid SPIFFE ID.
pub fn parse(id: &str) -> Result<Option<SpiffeId<'_>>, String> {
    let claims = id
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("spiffe:"));
    if !claims {
        return Ok(None);
    }
    let invalid = |reason: &str| Err(format!("{id} is not a valid SPIFFE ID: {reason}"));
    let Some(rest) = id.strip_prefix("spiffe://") else {
        return invalid("it must start with spiffe:// in lowercase");
    };
    if id.len() > MAX_ID_BYTES {
        return invalid("it is longer than 2048 bytes");
    }
    let (trust_domain, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
    if trust_domain.is_empty() {
        return invalid("the trust domain is missing");
    }
    if trust_domain.len() > MAX_TRUST_DOMAIN_BYTES {
        return invalid("the trust domain is longer than 255 bytes");
    }
    if !trust_domain
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte))
    {
        return invalid(
            "the trust domain may contain only lowercase letters, digits, dots, dashes and underscores",
        );
    }
    if !path.is_empty() {
        for segment in path[1..].split('/') {
            match segment {
                "" => return invalid("a path segment is empty or the path ends with /"),
                "." | ".." => return invalid("a path segment is . or .."),
                _ if !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte)) =>
                {
                    return invalid(
                        "a path segment may contain only letters, digits, dots, dashes and underscores",
                    );
                }
                _ => {}
            }
        }
    }
    Ok(Some(SpiffeId { trust_domain, path }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn valid_ids_split_into_trust_domain_and_path() {
        assert_eq!(
            parse("spiffe://example.org/agent/release-bot").unwrap(),
            Some(SpiffeId {
                trust_domain: "example.org",
                path: "/agent/release-bot"
            })
        );
        assert_eq!(
            parse("spiffe://td_1.example-2").unwrap(),
            Some(SpiffeId {
                trust_domain: "td_1.example-2",
                path: ""
            })
        );
        assert_eq!(
            parse("spiffe://example.org/A.b-c_d/9")
                .unwrap()
                .unwrap()
                .path,
            "/A.b-c_d/9"
        );
    }

    #[test]
    fn other_schemes_are_not_spiffe_ids() {
        for id in [
            "agent://claude-code/s1",
            "principal://local-user",
            "spiffe",
            "",
        ] {
            assert_eq!(parse(id).unwrap(), None, "{id}");
        }
    }

    #[test]
    fn malformed_ids_are_refused_with_a_reason() {
        for id in [
            "SPIFFE://example.org/a",
            "spiffe:example.org/a",
            "spiffe:///a",
            "spiffe://Example.org/a",
            "spiffe://example.org:8443/a",
            "spiffe://user@example.org/a",
            "spiffe://example.org/",
            "spiffe://example.org//a",
            "spiffe://example.org/a/",
            "spiffe://example.org/./a",
            "spiffe://example.org/a/..",
            "spiffe://example.org/a%20b",
            "spiffe://example.org/a?b",
            "spiffe://example.org/a#b",
            "spiffe://example.org/a b",
        ] {
            let error = parse(id).unwrap_err();
            assert!(error.contains("not a valid SPIFFE ID"), "{id}: {error}");
        }
        let long_domain = format!("spiffe://{}/a", "a".repeat(256));
        assert!(parse(&long_domain).is_err());
        let long_id = format!("spiffe://example.org/{}", "a".repeat(2048));
        assert!(parse(&long_id).is_err());
    }
}

//! Hosts: extracting them from URLs and matching them against allowlists.

/// The host a URL or `host[:port][/path]` reference names, lowercased, without credentials or
/// port. `None` if there is no plausible host.
#[must_use]
pub fn host_of(reference: &str) -> Option<String> {
    let reference = reference.trim();
    let rest = match reference.split_once("://") {
        Some((scheme, rest)) => {
            if scheme.is_empty()
                || !scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
            {
                return None;
            }
            rest
        }
        // `git@github.com:org/repo.git`, scp style.
        None if reference.contains('@') && reference.contains(':') && !reference.contains('/') => {
            reference
        }
        None => reference,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let plausible = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-.:_".contains(c))
        && (host.contains('.') || host == "localhost" || host.contains(':'));
    plausible.then_some(host)
}

/// Whether a host is this machine.
#[must_use]
pub fn is_local(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "::1"
        || host == "0.0.0.0"
        || host == "host.docker.internal"
        || (host.starts_with("127.") && host.split('.').all(|part| part.parse::<u8>().is_ok()))
}

/// Whether `host` matches an allowlist entry: `example.com` matches only itself; `.example.com`
/// and `*.example.com` match the domain and every subdomain.
#[must_use]
pub fn allowed(host: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        let pattern = pattern.trim().to_ascii_lowercase();
        if let Some(domain) = pattern
            .strip_prefix("*.")
            .or_else(|| pattern.strip_prefix('.'))
        {
            host == domain || host.ends_with(&format!(".{domain}"))
        } else {
            host == pattern
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_hosts() {
        assert_eq!(host_of("https://Docs.RS/serde").as_deref(), Some("docs.rs"));
        assert_eq!(
            host_of("https://user:pw@api.example.com:8443/x?y").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(host_of("example.com/path").as_deref(), Some("example.com"));
        assert_eq!(
            host_of("git@github.com:org/repo.git").as_deref(),
            Some("github.com")
        );
        assert_eq!(host_of("http://[::1]:3000/").as_deref(), Some("::1"));
        assert_eq!(
            host_of("http://localhost:3000").as_deref(),
            Some("localhost")
        );
        assert_eq!(host_of("-fsSL"), None);
        // Lenient by design: callers decide which arguments are URLs.
        assert_eq!(host_of("output.json").as_deref(), Some("output.json"));
    }

    #[test]
    fn matches_allowlists() {
        let allow = vec!["pypi.org".to_owned(), "*.githubusercontent.com".to_owned()];
        assert!(allowed("pypi.org", &allow));
        assert!(!allowed("evil-pypi.org", &allow));
        assert!(allowed("raw.githubusercontent.com", &allow));
        assert!(!allowed("githubusercontent.com.evil.io", &allow));
        assert!(is_local("127.0.0.1"));
        assert!(!is_local("127.evil.com.example"));
    }
}

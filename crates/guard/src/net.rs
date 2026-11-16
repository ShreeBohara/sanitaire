//! Hosts: extracting them from URLs and matching them against allowlists.

/// The host a URL or `host[:port][/path]` reference names, lowercased, without credentials or
/// port.
///
/// `None` when there is no plausible host, and also when URL parsers could disagree about which
/// host it is: a backslash, whitespace or a control character before the query, or more than one
/// `@` in the authority. `https://evil.example\@docs.rs/` names `evil.example` to a WHATWG
/// parser (the backslash ends the host) but `docs.rs` to a naive one, so the guard refuses to
/// guess. Callers must treat `None` for a URL as an unknown remote host: never local, never
/// trusted, never allowlisted.
#[must_use]
pub fn host_of(reference: &str) -> Option<String> {
    let reference = reference.trim();
    let head = reference.split(['?', '#']).next().unwrap_or(reference);
    if head.contains('\\') || head.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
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
        None => reference,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.matches('@').count() > 1 {
        return None;
    }
    let host_port = authority.rsplit('@').next()?;
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let plausible = !host.is_empty()
        && host != ".."
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-.:_".contains(c))
        && (host.contains('.') || host == "localhost" || host.contains(':'));
    plausible.then_some(host)
}

/// The host a remote reference names, or `unknown-host` when [`host_of`] will not say.
#[must_use]
pub fn remote_host(reference: &str) -> String {
    host_of(reference).unwrap_or_else(|| UNKNOWN.to_owned())
}

/// The name used for a host the guard could not determine.
pub const UNKNOWN: &str = "unknown-host";

/// Whether a reference names another machine rather than a local path: a URL other than
/// `file://`, or scp-style `[user@]host:path`.
#[must_use]
pub fn looks_remote(reference: &str) -> bool {
    if let Some((scheme, _)) = reference.split_once("://") {
        return !scheme.eq_ignore_ascii_case("file");
    }
    // scp style: a colon before any slash, as in `git@github.com:org/repo.git`.
    reference
        .split_once(':')
        .is_some_and(|(before, _)| !before.is_empty() && !before.contains('/'))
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
    fn refuses_hosts_that_parsers_disagree_about() {
        // A WHATWG parser ends the host at the backslash: the request goes to evil.example.
        assert_eq!(host_of("https://evil.example\\@docs.rs/"), None);
        assert_eq!(host_of("http://evil.example\\@127.0.0.1/"), None);
        assert_eq!(host_of("https:\\\\evil.example"), None);
        assert_eq!(host_of("https://user:p@ss@docs.rs/"), None);
        assert_eq!(host_of("https://docs.rs\n.evil.example/"), None);
        assert_eq!(host_of("https://docs.rs\t.evil.example/"), None);
        // Percent-encoded, Unicode and numeric-shorthand hosts are not guessed at either.
        assert_eq!(host_of("http://docs%2Ers/"), None);
        assert_eq!(host_of("http://d\u{43e}cs.rs/"), None);
        assert_eq!(host_of("http://0x7f000001/"), None);
        // A single @ ends ordinary userinfo; the host is what follows it.
        assert_eq!(
            host_of("https://docs.rs:80@evil.example/").as_deref(),
            Some("evil.example")
        );
        assert_eq!(remote_host("https://evil.example\\@docs.rs/"), UNKNOWN);
        assert!(!is_local(UNKNOWN));
        assert!(!allowed(UNKNOWN, &["*.docs.rs".to_owned()]));
    }

    #[test]
    fn tells_remote_references_from_paths() {
        assert!(looks_remote("https://github.com/org/repo"));
        assert!(looks_remote("git@github.com:org/repo.git"));
        assert!(looks_remote("host:backup/"));
        assert!(!looks_remote("../sibling-repo"));
        assert!(!looks_remote("/srv/git/repo.git"));
        assert!(!looks_remote("file:///srv/git/repo.git"));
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

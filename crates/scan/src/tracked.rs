//! Which files of a repository are under version control.

use std::{cell::OnceCell, collections::BTreeSet, path::Path, process::Command};

/// The files under version control, listed when a rule asks for the first time. Without a `.git`
/// directory at the root (as in a CI checkout, which contains only committed files) every file
/// counts.
///
/// The answer comes from `git ls-files`, which reads the scanned repository's own `.git/config`.
/// A hostile repository can configure commands there (`core.fsmonitor`, for one), so git runs
/// only when a rule actually needs the answer, with the repository's command settings overridden
/// and the system and global configuration ignored.
#[derive(Debug, Default)]
pub(crate) struct Tracked {
    /// In lower case, as some systems see no difference.
    paths: OnceCell<Option<BTreeSet<String>>>,
}

impl Tracked {
    /// Whether the file at `path`, relative to `root`, is one of them. Git lists a submodule only
    /// by its directory.
    pub(crate) fn contains(&self, root: &Path, path: &str) -> bool {
        let Some(paths) = self.paths.get_or_init(|| list(root)) else {
            return true;
        };
        let path = path.to_ascii_lowercase();
        let parents = path.match_indices('/').map(|(at, _)| &path[..at]);
        parents
            .chain([path.as_str()])
            .any(|path| paths.contains(path))
    }
}

fn list(root: &Path) -> Option<BTreeSet<String>> {
    if !root.join(".git").exists() {
        return None;
    }
    let null_device = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let output = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_device)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.hooksPath=/nonexistent-sanitaire-hooks",
        ])
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--"])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    Some(
        String::from_utf8_lossy(&output.stdout)
            .split('\0')
            .filter(|path| !path.is_empty())
            .map(str::to_ascii_lowercase)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_found_by_its_directory_and_in_any_case() {
        let listed = ["dist/index.js", "lib"].map(ToOwned::to_owned);
        let tracked = Tracked {
            paths: OnceCell::from(Some(BTreeSet::from(listed))),
        };
        let contains = |path| tracked.contains(Path::new(""), path);
        assert!(contains("Dist/Index.js"));
        // Git lists nothing in a submodule.
        assert!(contains("lib/dist/index.js"));
        assert!(!contains("dist/other.js"));
        assert!(!contains("library/index.js"));
    }
}

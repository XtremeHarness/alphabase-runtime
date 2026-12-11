//! The host application's own private directories, closed to commands that
//! run inside the macOS sandbox.
//!
//! The workspace-write profile limits where a command may write but lets it
//! read almost everything, including the host's session records and
//! credential store. The host names those directories in the engine's
//! environment, and every sandboxed command's profile gains rules that deny
//! reading and writing them. The rules only deny, and come last, so nothing
//! the profile already refuses is reopened.
//!
//! Environment (paths separated by `:`), read once:
//!
//! - `ALPHABASE_PRIVATE_ROOTS`: closed to reads and writes. Setting it turns this on.
//! - `ALPHABASE_PRIVATE_ROOTS_OPEN`: inside those, left open (caches, configuration).
//! - `ALPHABASE_PRIVATE_ROOTS_READ`: inside those, left readable (helpers, tool results).
//! - `ALPHABASE_PRIVATE_ROOTS_WORKSPACES`: directories whose subdirectories are
//!   workspaces. A command's writable root strictly inside one is its own
//!   workspace and stays open; another session's stays closed.
//!
//! The engine's own shell snapshots stay readable: commands start by reading
//! them.

use crate::dev_private_paths::real;
use std::path::Path;
use std::path::PathBuf;
use std::sync::OnceLock;

const CLOSED: &str = "ALPHABASE_PRIVATE_ROOTS";
const OPEN: &str = "ALPHABASE_PRIVATE_ROOTS_OPEN";
const READ: &str = "ALPHABASE_PRIVATE_ROOTS_READ";
const WORKSPACES: &str = "ALPHABASE_PRIVATE_ROOTS_WORKSPACES";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct PrivateRoots {
    pub closed: Vec<PathBuf>,
    pub open: Vec<PathBuf>,
    pub read: Vec<PathBuf>,
    pub workspaces: Vec<PathBuf>,
}

fn listed(value: Option<String>) -> Vec<PathBuf> {
    value
        .unwrap_or_default()
        .split(':')
        .map(str::trim)
        .filter(|item| item.starts_with('/'))
        .map(PathBuf::from)
        .collect()
}

fn inside(parent: &Path, child: &Path) -> bool {
    child.starts_with(parent)
}

fn dedupe(paths: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths {
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

impl PrivateRoots {
    pub(crate) fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let closed = listed(lookup(CLOSED));
        if closed.is_empty() {
            return None;
        }
        let mut read = listed(lookup(READ));
        if let Some(home) = lookup("CODEX_HOME").map(PathBuf::from)
            && home.is_absolute()
        {
            read.push(home.join("shell_snapshots"));
        }
        Some(Self {
            closed,
            open: listed(lookup(OPEN)),
            read,
            workspaces: listed(lookup(WORKSPACES)),
        })
    }

    /// Rules to append to a sandboxed command's profile. `writable_roots` are
    /// the roots that profile lets the command write.
    pub(crate) fn rules(&self, writable_roots: &[PathBuf]) -> String {
        let real_all = |paths: &[PathBuf]| dedupe(paths.iter().map(|path| real(path)));
        // Closed roots as given and as they resolve now.
        let closed = dedupe(
            self.closed
                .iter()
                .flat_map(|path| [path.clone(), real(path)]),
        );
        let parents = real_all(&self.workspaces);
        let own: Vec<PathBuf> = writable_roots
            .iter()
            .map(|root| real(root))
            .filter(|root| {
                parents
                    .iter()
                    .any(|parent| root != parent && inside(parent, root))
            })
            .collect();
        let writable = dedupe(real_all(&self.open).into_iter().chain(own.iter().cloned()));
        let readable = dedupe(writable.iter().cloned().chain(real_all(&self.read)));
        // Tools that walk up from an open directory stat each closed
        // directory above it. Their attributes stay readable; listing them
        // does not.
        let mut ancestors: Vec<PathBuf> = Vec::new();
        for open in &readable {
            for ancestor in open.ancestors().skip(1) {
                let in_closed = closed.iter().any(|root| inside(root, ancestor));
                let in_open = readable.iter().any(|path| inside(path, ancestor));
                if in_closed && !in_open && !ancestors.iter().any(|known| known == ancestor) {
                    ancestors.push(ancestor.to_path_buf());
                }
            }
        }

        let quoted = |path: &Path| {
            format!(
                "\"{}\"",
                path.to_string_lossy()
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
            )
        };
        let any_closed = format!(
            "(require-any {})",
            closed
                .iter()
                .map(|path| format!("(subpath {})", quoted(path)))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let except = |paths: &[PathBuf], literals: &[PathBuf]| {
            paths
                .iter()
                .map(|path| format!(" (require-not (subpath {}))", quoted(path)))
                .chain(
                    literals
                        .iter()
                        .map(|path| format!(" (require-not (literal {}))", quoted(path))),
                )
                .collect::<String>()
        };
        let mut rules = String::from("; host application's private directories\n");
        rules.push_str(&format!(
            "(deny file-read* (require-all {any_closed}{}))\n",
            except(&readable, &ancestors)
        ));
        if !ancestors.is_empty() {
            rules.push_str(&format!(
                "(deny file-read-data {})\n",
                ancestors
                    .iter()
                    .map(|path| format!("(literal {})", quoted(path)))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        rules.push_str(&format!(
            "(deny file-write* (require-all {any_closed}{}))\n",
            except(&writable, &[])
        ));
        rules
    }
}

/// The host's private directories as the engine's environment named them.
pub(crate) fn configured() -> Option<&'static PrivateRoots> {
    static ROOTS: OnceLock<Option<PrivateRoots>> = OnceLock::new();
    ROOTS
        .get_or_init(|| PrivateRoots::from_lookup(|name| std::env::var(name).ok()))
        .as_ref()
}

/// Appends the private-directory rules to the profile in seatbelt arguments
/// (`-p <profile> ...`).
pub(crate) fn extend_profile(
    args: &mut [String],
    roots: &PrivateRoots,
    writable_roots: &[PathBuf],
) {
    if let Some(index) = args.iter().position(|arg| arg == "-p")
        && let Some(profile) = args.get_mut(index + 1)
    {
        profile.push('\n');
        profile.push_str(&roots.rules(writable_roots));
    }
}

#[cfg(test)]
#[path = "private_roots_tests.rs"]
mod tests;

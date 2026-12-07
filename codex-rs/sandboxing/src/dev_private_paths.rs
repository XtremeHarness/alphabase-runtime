//! Development-only trial: keep commands that run without a sandbox out of
//! the host application's own private directories.
//!
//! Off unless `ALPHABASE_DEV_PRIVATE_PATH_SANDBOX_DENY` is set by hand in the
//! engine's environment. It is not a product setting and nothing ships that
//! sets it. The trial it supports is recorded in the host repository's
//! `docs/adr/task-credential-boundary-scope.md` (revision of 2026-12-07).
//!
//! The profile allows everything and then denies reads and writes under the
//! listed roots, which is the opposite shape to the engine's own seatbelt
//! profiles. Two kinds of program cannot start inside any sandbox and are
//! exempted by exact path only, never by pattern:
//!
//! - `/bin/ps` and `/usr/bin/top`, which are setuid;
//! - the helper executables of listed browser bundles, which apply a sandbox
//!   of their own. A helper qualifies only if its signature refuses foreign
//!   libraries, and the profile makes its bundle unwritable.
//!
//! Environment (all paths separated by `:`):
//!
//! - `ALPHABASE_DEV_PRIVATE_PATH_SANDBOX_DENY`: roots closed to reads and writes. Required.
//! - `ALPHABASE_DEV_PRIVATE_PATH_SANDBOX_ALLOW`: directories inside those roots left open.
//! - `ALPHABASE_DEV_PRIVATE_PATH_SANDBOX_ALLOW_READ`: directories inside those roots left readable.
//! - `ALPHABASE_DEV_PRIVATE_PATH_SANDBOX_BROWSERS`: browser bundles whose helpers are exempted.
//!   Defaults to `/Applications/Google Chrome.app` when that exists.

use std::path::Path;
use std::path::PathBuf;
use std::sync::OnceLock;

const DENY: &str = "ALPHABASE_DEV_PRIVATE_PATH_SANDBOX_DENY";
const ALLOW: &str = "ALPHABASE_DEV_PRIVATE_PATH_SANDBOX_ALLOW";
const ALLOW_READ: &str = "ALPHABASE_DEV_PRIVATE_PATH_SANDBOX_ALLOW_READ";
const BROWSERS: &str = "ALPHABASE_DEV_PRIVATE_PATH_SANDBOX_BROWSERS";
const DEFAULT_BROWSER: &str = "/Applications/Google Chrome.app";
const SETUID_TOOLS: &[&str] = &["/bin/ps", "/usr/bin/top"];
const SEATBELT: &str = "/usr/bin/sandbox-exec";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Trial {
    pub deny: Vec<PathBuf>,
    pub allow: Vec<PathBuf>,
    pub allow_read: Vec<PathBuf>,
    /// Bundles made unwritable because executables inside them are exempt.
    pub protected_bundles: Vec<PathBuf>,
    /// Executables that start outside the profile, each named exactly.
    pub exempt: Vec<PathBuf>,
}

/// Seatbelt matches the path a file really has, so every path is resolved.
fn resolved(value: &str) -> Vec<PathBuf> {
    value
        .split(':')
        .map(str::trim)
        .filter(|item| item.starts_with('/'))
        .map(|item| std::fs::canonicalize(item).unwrap_or_else(|_| PathBuf::from(item)))
        .collect()
}

impl Trial {
    /// `None` unless the trial was switched on by hand.
    pub(crate) fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        qualifies: impl Fn(&Path) -> bool,
    ) -> Option<Self> {
        let deny = resolved(&lookup(DENY)?);
        if deny.is_empty() {
            return None;
        }
        let browsers = match lookup(BROWSERS) {
            Some(value) => resolved(&value),
            None if Path::new(DEFAULT_BROWSER).is_dir() => resolved(DEFAULT_BROWSER),
            None => Vec::new(),
        };
        let mut exempt: Vec<PathBuf> = SETUID_TOOLS.iter().map(PathBuf::from).collect();
        let mut protected_bundles = Vec::new();
        for bundle in browsers {
            let helpers: Vec<PathBuf> = helper_executables(&bundle)
                .into_iter()
                .filter(|helper| qualifies(helper))
                .collect();
            if !helpers.is_empty() {
                exempt.extend(helpers);
                protected_bundles.push(bundle);
            }
        }
        let mut allow_read = lookup(ALLOW_READ)
            .map(|value| resolved(&value))
            .unwrap_or_default();
        // Each command begins by reading the shell snapshot the engine keeps
        // in its own home, which usually lies inside a closed root.
        if let Some(home) = lookup("CODEX_HOME") {
            allow_read.extend(resolved(&format!("{home}/shell_snapshots")));
        }
        Some(Self {
            deny,
            allow: lookup(ALLOW)
                .map(|value| resolved(&value))
                .unwrap_or_default(),
            allow_read,
            protected_bundles,
            exempt,
        })
    }

    /// The seatbelt profile. Later rules win, so what is left open inside a
    /// closed root comes after the denial.
    pub(crate) fn profile(&self) -> String {
        let quoted = |path: &Path| {
            format!(
                "\"{}\"",
                path.to_string_lossy()
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
            )
        };
        let subpaths = |paths: &[PathBuf]| {
            paths
                .iter()
                .map(|path| format!("(subpath {})", quoted(path)))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let mut profile = String::from("(version 1)\n(allow default)\n");
        profile.push_str(&format!(
            "(deny file-read* file-write* {})\n",
            subpaths(&self.deny)
        ));
        if !self.allow.is_empty() {
            profile.push_str(&format!(
                "(allow file-read* file-write* {})\n",
                subpaths(&self.allow)
            ));
        }
        if !self.allow_read.is_empty() {
            profile.push_str(&format!(
                "(allow file-read* {})\n",
                subpaths(&self.allow_read)
            ));
        }
        let literals = self
            .exempt
            .iter()
            .map(|path| format!("(literal {})", quoted(path)))
            .collect::<Vec<_>>()
            .join(" ");
        profile.push_str(&format!(
            "(allow process-exec* {literals} (with no-sandbox))\n"
        ));
        if !self.protected_bundles.is_empty() {
            profile.push_str(&format!(
                "(deny file-write* {})\n",
                subpaths(&self.protected_bundles)
            ));
        }
        profile
    }

    pub(crate) fn wrap(&self, command: Vec<String>) -> Vec<String> {
        let mut wrapped = Vec::with_capacity(command.len() + 4);
        wrapped.push(SEATBELT.to_string());
        wrapped.push("-p".to_string());
        wrapped.push(self.profile());
        wrapped.push("--".to_string());
        wrapped.extend(command);
        wrapped
    }
}

/// `<bundle>/Contents/Frameworks/*.framework/Versions/*/Helpers/*.app/Contents/MacOS/* Helper*`.
/// Updaters and other tools shipped beside the helpers are not helpers.
fn helper_executables(bundle: &Path) -> Vec<PathBuf> {
    let children = |directory: PathBuf| -> Vec<PathBuf> {
        std::fs::read_dir(directory)
            .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
            .unwrap_or_default()
    };
    let named = |path: &Path, suffix: &str| {
        path.file_name()
            .is_some_and(|name| name.to_string_lossy().ends_with(suffix))
    };
    let mut found = Vec::new();
    for framework in children(bundle.join("Contents/Frameworks")) {
        if !named(&framework, ".framework") {
            continue;
        }
        for version in children(framework.join("Versions")) {
            // `Current` is a link to one of the others.
            if version.is_symlink() {
                continue;
            }
            for app in children(version.join("Helpers")) {
                if !named(&app, ".app") {
                    continue;
                }
                for executable in children(app.join("Contents/MacOS")) {
                    let helper = executable
                        .file_name()
                        .is_some_and(|name| name.to_string_lossy().contains(" Helper"));
                    if helper && executable.is_file() {
                        found.push(executable);
                    }
                }
            }
        }
    }
    found.sort();
    found
}

/// True when the executable's signature carries the hardened runtime and
/// library validation, so a library pushed in through the environment is not
/// loaded into a process that starts outside the profile.
fn refuses_foreign_libraries(executable: &Path) -> bool {
    let Ok(output) = std::process::Command::new("/usr/bin/codesign")
        .args(["-d", "--verbose=2"])
        .arg(executable)
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&output.stderr);
    text.lines()
        .find(|line| line.contains("flags="))
        .is_some_and(|line| line.contains("runtime") && line.contains("library-validation"))
}

/// The trial as the engine's environment set it, read once.
pub(crate) fn trial() -> Option<&'static Trial> {
    static TRIAL: OnceLock<Option<Trial>> = OnceLock::new();
    TRIAL
        .get_or_init(|| {
            let trial =
                Trial::from_lookup(|name| std::env::var(name).ok(), refuses_foreign_libraries);
            if let Some(trial) = &trial {
                tracing::warn!(
                    deny = ?trial.deny,
                    exempt = trial.exempt.len(),
                    "development trial: unsandboxed commands run under a private-path profile"
                );
            }
            trial
        })
        .as_ref()
}

#[cfg(test)]
#[path = "dev_private_paths_tests.rs"]
mod tests;

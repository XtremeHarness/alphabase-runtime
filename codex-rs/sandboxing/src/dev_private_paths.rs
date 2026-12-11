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
//!
//! Not covered: a command the zsh-fork escalation broker runs unsandboxed
//! (that feature is under development and off). A command sent to an
//! executor keeps its native form in transit and is wrapped by the executor
//! that starts it, if that executor is a Mac with the trial on. An engine
//! home that is relative or unset gets no snapshot allowance.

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

fn listed(value: &str) -> Vec<PathBuf> {
    value
        .split(':')
        .map(str::trim)
        .filter(|item| item.starts_with('/'))
        .map(PathBuf::from)
        .collect()
}

/// Seatbelt matches the path a file really has. Resolved when a profile is
/// built, not when the trial is read: a root that does not exist yet, or
/// whose parent is a link, has no settled spelling until then.
pub(crate) fn real(path: &Path) -> PathBuf {
    if let Ok(resolved) = std::fs::canonicalize(path) {
        return resolved;
    }
    // Not there yet: resolve the nearest ancestor that is, and keep the rest.
    let mut missing = Vec::new();
    let mut current = path;
    while let Some(parent) = current.parent() {
        if let Some(name) = current.file_name() {
            missing.push(name.to_os_string());
        }
        if let Ok(resolved) = std::fs::canonicalize(parent) {
            return missing
                .iter()
                .rev()
                .fold(resolved, |path, name| path.join(name));
        }
        current = parent;
    }
    path.to_path_buf()
}

impl Trial {
    /// `None` unless the trial was switched on by hand.
    pub(crate) fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        qualifies: impl Fn(&Path) -> bool,
    ) -> Option<Self> {
        let deny = listed(&lookup(DENY)?);
        if deny.is_empty() {
            return None;
        }
        let browsers: Vec<PathBuf> = match lookup(BROWSERS) {
            Some(value) => listed(&value),
            None if Path::new(DEFAULT_BROWSER).is_dir() => listed(DEFAULT_BROWSER),
            None => Vec::new(),
        }
        .iter()
        .map(|bundle| real(bundle))
        .collect();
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
        // What is left open is settled once, here: resolved again later, a
        // link the task can rewrite would carry an allowance into a closed
        // root.
        let settled = |paths: Vec<PathBuf>| paths.iter().map(|path| real(path)).collect::<Vec<_>>();
        let mut allow_read = lookup(ALLOW_READ)
            .map(|value| settled(listed(&value)))
            .unwrap_or_default();
        // Each command begins by reading the shell snapshot the engine keeps
        // in its own home, which usually lies inside a closed root. This opens
        // the snapshots of every session under that home, which hold exported
        // shell variables: acceptable for a trial, not for a product.
        if let Some(home) = lookup("CODEX_HOME").map(PathBuf::from)
            && home.is_absolute()
        {
            allow_read.push(real(&home.join("shell_snapshots")));
        }
        Some(Self {
            deny,
            allow: lookup(ALLOW)
                .map(|value| settled(listed(&value)))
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
        // A closed root is named as given and as it resolves now: one that
        // did not exist when the trial was read is closed at its real path.
        let mut closed: Vec<PathBuf> = Vec::new();
        for path in self.deny.iter().flat_map(|path| [path.clone(), real(path)]) {
            if !closed.contains(&path) {
                closed.push(path);
            }
        }
        let mut profile = String::from("(version 1)\n(allow default)\n");
        profile.push_str(&format!(
            "(deny file-read* file-write* {})\n",
            subpaths(&closed)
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
        // A directory left open inside a closed root is reached through
        // closed directories. Tools that resolve or search upward from it
        // (git, Chrome) stat each of them and give up when refused. Their
        // attributes are allowed, one by one; listing them and anything else
        // in them stays closed.
        let mut ancestors: Vec<PathBuf> = Vec::new();
        for open in self.allow.iter().chain(&self.allow_read) {
            for ancestor in open.ancestors().skip(1) {
                let closed_here = closed.iter().any(|root| ancestor.starts_with(root));
                if closed_here && !ancestors.iter().any(|known| known == ancestor) {
                    ancestors.push(ancestor.to_path_buf());
                }
            }
        }
        if !ancestors.is_empty() {
            profile.push_str(&format!(
                "(allow file-read-metadata {})\n",
                ancestors
                    .iter()
                    .map(|path| format!("(literal {})", quoted(path)))
                    .collect::<Vec<_>>()
                    .join(" ")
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
        self.wrap_named(command, None)
    }

    /// `wrap`, for a command whose first argument is to read as `arg0`: the
    /// launcher's own override would rename the sandbox launcher instead.
    pub(crate) fn wrap_named(&self, command: Vec<String>, arg0: Option<&str>) -> Vec<String> {
        let mut wrapped = Vec::with_capacity(command.len() + 8);
        wrapped.push(SEATBELT.to_string());
        wrapped.push("-p".to_string());
        wrapped.push(self.profile());
        wrapped.push("--".to_string());
        if let Some(arg0) = arg0 {
            // bash by name: `exec -a` is not in every shell that can stand at /bin/sh.
            wrapped.push("/bin/bash".to_string());
            wrapped.push("-c".to_string());
            wrapped.push("exec -a \"$0\" \"$@\"".to_string());
            wrapped.push(arg0.to_string());
        }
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

/// True when a library pushed in through the environment is not loaded into
/// the executable, which starts outside the profile: its signature is valid
/// and carries the hardened runtime, and it holds no entitlement that relaxes
/// that. (A renderer holds `allow-jit` and no `library-validation` flag, and
/// still refuses a foreign library; measured.)
fn refuses_foreign_libraries(executable: &Path) -> bool {
    let codesign = |args: &[&str]| {
        std::process::Command::new("/usr/bin/codesign")
            .args(args)
            .arg(executable)
            .output()
            .ok()
    };
    let Some(verified) = codesign(&["--verify", "--strict"]) else {
        return false;
    };
    let Some(described) = codesign(&["-d", "--verbose=2"]) else {
        return false;
    };
    let Some(entitlements) = codesign(&["-d", "--entitlements", "-"]) else {
        return false;
    };
    // An inspection that failed says nothing about what the signature allows.
    if !described.status.success() || !entitlements.status.success() {
        return false;
    }
    signature_refuses_foreign_libraries(
        verified.status.success(),
        &String::from_utf8_lossy(&described.stderr),
        &String::from_utf8_lossy(&entitlements.stdout),
    )
}

pub(crate) fn signature_refuses_foreign_libraries(
    verified: bool,
    description: &str,
    entitlements: &str,
) -> bool {
    const RELAXING: &[&str] = &[
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.get-task-allow",
    ];
    let hardened = description
        .lines()
        .find(|line| line.contains("flags="))
        .is_some_and(|line| {
            line.split(['(', ')', ','])
                .any(|flag| flag.trim() == "runtime")
        });
    verified && hardened && !RELAXING.iter().any(|name| entitlements.contains(name))
}

/// For a launcher outside this crate that starts a command with no sandbox:
/// the command as the trial would run it, or `None` when the trial is off.
/// The caller must drop its own `arg0` override when it uses the result.
pub fn wrap_unsandboxed(command: Vec<String>, arg0: Option<&str>) -> Option<Vec<String>> {
    // An empty command is the caller's to refuse; wrapping would hide it.
    if command.is_empty() {
        return None;
    }
    trial().map(|trial| trial.wrap_named(command, arg0))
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

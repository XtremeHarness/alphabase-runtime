//! Where a forced `rm` (`rm -rf`, `rm -f`, ...) may act without being treated
//! as dangerous: strictly inside the session's workspace or a temporary
//! directory, with every target named literally.
//!
//! A pattern list judged the spelling of the command: it refused clearing a
//! scratch directory under `/tmp` while `find -delete` passed. This judges the
//! targets instead. Anything it cannot resolve with certainty stays dangerous.

use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ForcedRmScope {
    roots: Vec<PathBuf>,
    /// The session's workspaces. Deleting one of them, or anything that
    /// holds one, is never contained, even when it lies in a temporary
    /// directory.
    workspaces: Vec<PathBuf>,
    cwd: PathBuf,
    /// False when the command changes directory, so a relative target cannot
    /// be resolved against the working directory it started in.
    relative_targets: bool,
}

const GLOB: &[char] = &['*', '?', '[', ']', '{', '}'];
/// Words whose value the shell decides at run time.
const UNRESOLVED: &[char] = &['$', '`', '~', '\n', '\0'];

impl ForcedRmScope {
    /// `workspace_roots` are the session's own; temporary directories are added.
    pub(crate) fn new(workspace_roots: Vec<PathBuf>, cwd: PathBuf, command: &[String]) -> Self {
        let temporary = vec![
            std::env::temp_dir(),
            PathBuf::from("/tmp"),
            PathBuf::from("/var/tmp"),
        ];
        Self::with_temporary(workspace_roots, temporary, cwd, command)
    }

    pub(crate) fn with_temporary(
        workspace_roots: Vec<PathBuf>,
        temporary: Vec<PathBuf>,
        cwd: PathBuf,
        command: &[String],
    ) -> Self {
        let workspaces: Vec<PathBuf> = workspace_roots
            .iter()
            .filter(|root| root.is_absolute())
            .map(|root| real(root))
            .collect();
        let mut roots: Vec<PathBuf> = Vec::new();
        for root in workspace_roots.into_iter().chain(temporary) {
            if !root.is_absolute() {
                continue;
            }
            let root = real(&root);
            // A root at the top of the filesystem or the home folder contains
            // everything worth protecting.
            if root.parent().is_none() || dirs_home().is_some_and(|home| home == root) {
                continue;
            }
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
        Self {
            roots,
            workspaces,
            cwd,
            relative_targets: !changes_directory(command),
        }
    }

    /// True when every target of this `rm` lies strictly inside a root.
    pub(crate) fn contains(&self, rm_args: &[String]) -> bool {
        let mut targets = Vec::new();
        let mut operands_only = false;
        for arg in rm_args {
            if !operands_only && arg == "--" {
                operands_only = true;
                continue;
            }
            if !operands_only && arg.starts_with('-') && arg != "-" {
                continue;
            }
            targets.push(arg);
        }
        !targets.is_empty() && targets.iter().all(|target| self.contains_target(target))
    }

    fn contains_target(&self, target: &str) -> bool {
        if target.is_empty() || target.contains(UNRESOLVED) {
            return false;
        }
        let path = Path::new(target);
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else if self.relative_targets && self.cwd.is_absolute() {
            self.cwd.join(path)
        } else {
            return false;
        };
        // A glob deletes whatever its fixed prefix holds: judge the prefix,
        // which must itself be inside a root, not the root itself.
        let fixed: PathBuf = path
            .components()
            .take_while(|component| !component.as_os_str().to_string_lossy().contains(GLOB))
            .collect();
        let globbed = fixed != path;
        if globbed
            && path
                .components()
                .skip(fixed.components().count())
                .any(|component| matches!(component, Component::ParentDir))
        {
            return false;
        }
        // `rm` removes a link it is given, not what the link points to, so a
        // plain target is judged by its own location. A glob expands inside
        // the directory its prefix points to, and a target ending in `/` or
        // `/.` names that directory too: both follow links all the way.
        let follows = globbed
            || target.ends_with('/')
            || target.ends_with("/.")
            || target == "."
            || target.ends_with("/..")
            || target == "..";
        let resolved = if follows {
            let full = if globbed { &fixed } else { &path };
            if full
                .components()
                .any(|component| matches!(component, Component::ParentDir))
            {
                // Resolved by the filesystem only when the path exists.
                match std::fs::canonicalize(full) {
                    Ok(resolved) => resolved,
                    Err(_) => return false,
                }
            } else {
                real(full)
            }
        } else {
            let Some(resolved) = resolve_target(&path) else {
                return false;
            };
            resolved
        };
        if self
            .workspaces
            .iter()
            .any(|workspace| workspace.starts_with(&resolved))
        {
            return false;
        }
        self.roots
            .iter()
            .any(|root| resolved != *root && resolved.starts_with(root))
    }
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .map(|home| real(&home))
}

/// The path a target names once links are followed, without following the
/// target itself: `rm` removes a link, not what it points to. `None` when the
/// path ends in `.` or `..`.
fn resolve_target(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let parent = path.parent()?;
    Some(real(parent).join(name))
}

/// The real path of `path`, resolving its nearest existing ancestor and
/// keeping the rest. Any `..` after that ancestor is refused by returning the
/// path unchanged, which no root contains as a strict descendant by accident.
fn real(path: &Path) -> PathBuf {
    if let Ok(resolved) = std::fs::canonicalize(path) {
        return resolved;
    }
    let mut missing = Vec::new();
    let mut current = path;
    while let Some(parent) = current.parent() {
        match current.components().next_back() {
            Some(Component::Normal(name)) => missing.push(name.to_os_string()),
            // `.`, `..` or a root inside a path that does not exist yet:
            // give up rather than guess.
            _ => return PathBuf::from("/nonexistent-forced-rm-target"),
        }
        if let Ok(resolved) = std::fs::canonicalize(parent) {
            return missing
                .iter()
                .rev()
                .fold(resolved, |path, name| path.join(name));
        }
        current = parent;
    }
    PathBuf::from("/nonexistent-forced-rm-target")
}

fn changes_directory(command: &[String]) -> bool {
    command.iter().any(|word| {
        word.split(|c: char| {
            c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '{' | '}')
        })
        .any(|token| matches!(token, "cd" | "pushd" | "popd"))
    })
}

#[cfg(test)]
#[path = "forced_rm_scope_tests.rs"]
mod tests;

use super::*;
use std::collections::HashMap;
use std::process::Command;

fn lookup(values: &[(&str, String)]) -> impl Fn(&str) -> Option<String> {
    let values: HashMap<String, String> = values
        .iter()
        .map(|(name, value)| ((*name).to_string(), value.clone()))
        .collect();
    move |name| values.get(name).cloned()
}

#[test]
fn off_unless_the_host_names_its_private_directories() {
    assert_eq!(PrivateRoots::from_lookup(lookup(&[])), None);
    assert_eq!(
        PrivateRoots::from_lookup(lookup(&[(OPEN, "/a".to_string())])),
        None
    );
}

/// A command under the restricted profile plus these rules: the host's data,
/// another session's workspace and the credential store are closed; the
/// session's own workspace, the cache, helpers and git keep working.
#[test]
fn a_sandboxed_command_is_kept_out_of_private_directories_and_nothing_else() {
    let root = tempfile::tempdir().expect("tempdir");
    let base = root.path().canonicalize().expect("canonical");
    let profile = base.join("profile");
    let data = profile.join("data");
    let mine = data.join("worktree").join("mine");
    let theirs = data.join("worktree").join("theirs");
    let cache = profile.join("cache");
    let bin = data.join("bin");
    let credentials = base.join("credentials");
    for directory in [&mine, &theirs, &cache, &bin, &credentials] {
        std::fs::create_dir_all(directory).expect("mkdir");
    }
    std::fs::write(data.join("record.json"), "private needle").expect("write");
    std::fs::write(theirs.join("f"), "their needle").expect("write");
    std::fs::write(mine.join("f"), "my needle").expect("write");
    std::fs::write(bin.join("tool"), "tool needle").expect("write");
    std::fs::write(credentials.join("auth.json"), "vault needle").expect("write");

    let roots = PrivateRoots::from_lookup(lookup(&[
        (
            CLOSED,
            format!("{}:{}", profile.display(), credentials.display()),
        ),
        (OPEN, cache.display().to_string()),
        (READ, bin.display().to_string()),
        (WORKSPACES, data.join("worktree").display().to_string()),
    ]))
    .expect("roots");
    let rules = roots.rules(std::slice::from_ref(&mine));
    assert!(!rules.contains("(allow"), "the rules only deny:\n{rules}");

    // A profile shaped like the engine's restricted one: deny by default,
    // read everywhere, write only the session's workspace and the cache.
    let policy = format!(
        "(version 1)\n(deny default)\n(allow process-exec process-fork signal sysctl-read mach-lookup ipc-posix-shm file-ioctl)\n(allow file-read*)\n(allow file-write* (subpath \"{}\") (subpath \"{}\") (literal \"/dev/null\"))\n{rules}",
        mine.display(),
        cache.display()
    );
    let run = |script: &str| {
        let output = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &policy, "/bin/sh", "-c", script])
            .output()
            .expect("sandbox-exec runs");
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let at = |path: &Path| format!("'{}'", path.display());

    let (ok, _, stderr) = run(&format!("cat {}", at(&mine.join("f"))));
    if !ok && stderr.contains("sandbox_apply: Operation not permitted") {
        return;
    }
    assert!(ok, "the session's own workspace is readable: {stderr}");

    for (what, script) in [
        (
            "a host record",
            format!("cat {}", at(&data.join("record.json"))),
        ),
        (
            "another session's workspace",
            format!("cat {}", at(&theirs.join("f"))),
        ),
        (
            "the credential store",
            format!("cat {}", at(&credentials.join("auth.json"))),
        ),
        (
            "a listing of the data directory",
            format!("ls {}", at(&data)),
        ),
    ] {
        let (ok, out, _) = run(&script);
        assert!(
            !ok || out.trim().is_empty(),
            "{what} must stay closed: {out}"
        );
        assert!(
            !out.contains("needle") && !out.contains("record.json"),
            "{what}: {out}"
        );
    }
    let (ok, _, _) = run(&format!("echo x > {}", at(&bin.join("tool"))));
    assert!(!ok, "helpers stay unwritable");

    let (ok, out, stderr) = run(&format!(
        "cat {} && echo more >> {} && cat {} && echo x > {}",
        at(&mine.join("f")),
        at(&mine.join("f")),
        at(&bin.join("tool")),
        at(&cache.join("c"))
    ));
    assert!(ok, "{stderr}");
    assert!(out.contains("my needle") && out.contains("tool needle"));
    let (ok, _, stderr) = run(&format!(
        "cd {} && git init -q repo && git -C repo status --short",
        at(&mine)
    ));
    assert!(ok, "git works in the session's workspace: {stderr}");
}

#[test]
fn a_writable_root_that_is_not_a_session_workspace_stays_closed() {
    let roots = PrivateRoots {
        closed: vec![PathBuf::from("/p")],
        open: vec![],
        read: vec![],
        workspaces: vec![PathBuf::from("/p/data/worktree")],
    };
    // The data directory itself, a workspace parent, and the closed root are
    // never opened by being a command's writable root.
    let rules = roots.rules(&[
        PathBuf::from("/p/data"),
        PathBuf::from("/p/data/worktree"),
        PathBuf::from("/p"),
    ]);
    assert!(
        !rules.contains("require-not (subpath \"/p/data\")"),
        "{rules}"
    );
    assert!(
        !rules.contains("require-not (subpath \"/p/data/worktree\")"),
        "{rules}"
    );
    let opened = roots.rules(&[PathBuf::from("/p/data/worktree/mine")]);
    assert!(
        opened.contains("(require-not (subpath \"/p/data/worktree/mine\"))"),
        "{opened}"
    );
}

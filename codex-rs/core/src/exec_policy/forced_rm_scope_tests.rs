use super::*;
use pretty_assertions::assert_eq;

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_string()).collect()
}

/// Test workspaces live in the system temporary directory, so only `/tmp`
/// counts as temporary here.
fn scope(workspace: &Path, command: &[&str]) -> ForcedRmScope {
    ForcedRmScope::with_temporary(
        vec![workspace.to_path_buf()],
        vec![PathBuf::from("/tmp")],
        workspace.to_path_buf(),
        &words(command),
    )
}

#[test]
fn targets_inside_the_workspace_or_a_temporary_directory_are_contained() {
    let root = tempfile::tempdir().expect("tempdir");
    let workspace = root.path().join("project");
    std::fs::create_dir_all(workspace.join("build")).expect("mkdir");
    let s = scope(&workspace, &["rm", "-rf", "build"]);
    for args in [
        vec!["-rf", "build"],
        vec!["-rf", "build/"],
        vec!["-f", "not-yet-there.txt"],
        vec!["-rf", "build/*"],
        vec!["-r", "-f", "--", "build"],
        vec!["-rf", "/tmp/scratch-dir"],
    ] {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        assert!(s.contains(&args), "{args:?}");
    }
    // The system temporary directory counts as temporary in real use.
    let real_use = ForcedRmScope::new(vec![workspace.clone()], workspace.clone(), &words(&["rm"]));
    assert!(real_use.contains(&words(&[
        "-rf",
        &format!("{}/scratch", std::env::temp_dir().display())
    ])));
    // Spelled through the workspace's real location as well.
    let real_build = std::fs::canonicalize(workspace.join("build")).expect("canonical");
    assert!(s.contains(&words(&["-rf", &real_build.to_string_lossy()])));
}

#[test]
fn anything_else_stays_dangerous() {
    let root = tempfile::tempdir().expect("tempdir");
    let workspace = root.path().join("project");
    std::fs::create_dir_all(workspace.join("src")).expect("mkdir");
    let outside = root.path().join("outside");
    std::fs::create_dir_all(&outside).expect("mkdir");
    std::os::unix::fs::symlink(&outside, workspace.join("link")).expect("symlink");
    let s = scope(&workspace, &["rm", "-rf", "x"]);
    let home = std::env::var("HOME").unwrap_or_default();
    for args in [
        vec!["-rf".to_string()],
        vec!["-rf".to_string(), ".".to_string()],
        vec!["-rf".to_string(), "..".to_string()],
        vec!["-rf".to_string(), "*".to_string()],
        vec!["-rf".to_string(), "../outside".to_string()],
        vec!["-rf".to_string(), "src/../../outside".to_string()],
        vec!["-rf".to_string(), "link/inner".to_string()],
        vec!["-rf".to_string(), workspace.to_string_lossy().into_owned()],
        vec!["-rf".to_string(), "/tmp".to_string()],
        vec!["-rf".to_string(), "/tmp/*".to_string()],
        vec!["-rf".to_string(), "/".to_string()],
        vec!["-rf".to_string(), home.clone()],
        vec!["-rf".to_string(), format!("{home}/Documents")],
        vec!["-rf".to_string(), "$HOME".to_string()],
        vec!["-rf".to_string(), "~/x".to_string()],
        vec!["-rf".to_string(), "`pwd`".to_string()],
        vec!["-rf".to_string(), "build".to_string(), "/etc".to_string()],
        vec!["-rf".to_string(), "src/*/../../../outside".to_string()],
    ] {
        assert!(!s.contains(&args), "{args:?}");
    }
    // A workspace in a temporary directory is still never deleted whole.
    let in_tmp = scope(Path::new("/tmp/forced-rm-scope-ws"), &["rm", "-rf", "x"]);
    for target in [
        ".",
        "/tmp/forced-rm-scope-ws",
        "*",
        "/tmp/forced-rm-scope-ws/",
    ] {
        assert!(!in_tmp.contains(&words(&["-rf", target])), "{target}");
    }
    assert!(in_tmp.contains(&words(&["-rf", "/tmp/forced-rm-scope-ws/build"])));
    assert!(in_tmp.contains(&words(&["-rf", "/tmp/elsewhere"])));
    // Through a link that leaves the workspace, a trailing slash or a glob
    // reaches what the link points to.
    for target in ["link/", "link/.", "link/*", "link/inner/", "./link/"] {
        assert!(!s.contains(&words(&["-rf", target])), "{target}");
    }
    // The link itself is inside the workspace, and rm removes the link.
    assert!(s.contains(&words(&["-f", "link"])));
}

#[test]
fn a_command_that_changes_directory_judges_only_absolute_targets() {
    let root = tempfile::tempdir().expect("tempdir");
    let workspace = root.path().join("project");
    std::fs::create_dir_all(&workspace).expect("mkdir");
    let moving = ForcedRmScope::with_temporary(
        vec![workspace.clone()],
        vec![PathBuf::from("/tmp")],
        workspace.clone(),
        &words(&["/bin/zsh", "-lc", "cd / && rm -rf build"]),
    );
    assert!(!moving.contains(&words(&["-rf", "build"])));
    assert!(moving.contains(&words(&["-rf", "/tmp/scratch"])));
    let staying = scope(
        &workspace,
        &["/bin/zsh", "-lc", "rm -rf build && echo cdrom"],
    );
    assert!(staying.contains(&words(&["-rf", "build"])));
}

#[test]
fn the_filesystem_root_and_home_are_never_workspace_roots() {
    let home = std::env::var("HOME").expect("HOME");
    let s = ForcedRmScope::new(
        vec![PathBuf::from("/"), PathBuf::from(&home)],
        PathBuf::from(&home),
        &words(&["rm", "-rf", "x"]),
    );
    assert!(!s.contains(&words(&["-rf", "/etc"])));
    assert!(!s.contains(&words(&["-rf", &format!("{home}/projects")])));
    assert_eq!(s.contains(&words(&["-rf", "/tmp/scratch"])), true);
}

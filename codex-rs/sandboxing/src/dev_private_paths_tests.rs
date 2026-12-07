use super::*;
use pretty_assertions::assert_eq;
use std::collections::HashMap;
use std::process::Command;

fn lookup(values: &[(&str, String)]) -> impl Fn(&str) -> Option<String> {
    let values: HashMap<String, String> = values
        .iter()
        .map(|(name, value)| ((*name).to_string(), value.clone()))
        .collect();
    move |name| values.get(name).cloned()
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[test]
fn the_trial_is_off_unless_roots_are_named_by_hand() {
    assert_eq!(Trial::from_lookup(lookup(&[]), |_| true), None);
    assert_eq!(
        Trial::from_lookup(lookup(&[(DENY, " : relative/path".to_string())]), |_| true),
        None
    );
    // The other variables switch nothing on by themselves.
    assert_eq!(
        Trial::from_lookup(lookup(&[(ALLOW, "/tmp".to_string())]), |_| true),
        None
    );
}

#[test]
fn only_qualifying_helpers_of_a_listed_bundle_are_exempt_and_never_its_other_tools() {
    let root = tempfile::tempdir().expect("tempdir");
    let root_path = root.path().canonicalize().expect("canonical");
    let bundle = root_path.join("Browser.app");
    let helpers =
        bundle.join("Contents/Frameworks/Browser Framework.framework/Versions/1.0/Helpers");
    let make = |app: &str, name: &str| {
        let directory = helpers.join(app).join("Contents/MacOS");
        std::fs::create_dir_all(&directory).expect("mkdir");
        let file = directory.join(name);
        std::fs::write(&file, "x").expect("write");
        file
    };
    let renderer = make("Browser Helper (Renderer).app", "Browser Helper (Renderer)");
    let unsigned = make("Browser Helper (GPU).app", "Browser Helper (GPU)");
    make("Updater.app", "Updater");
    let private = root_path.join("private");
    std::fs::create_dir_all(&private).expect("mkdir");
    let trial = Trial::from_lookup(
        lookup(&[(DENY, text(&private)), (BROWSERS, text(&bundle))]),
        move |helper| helper != unsigned,
    )
    .expect("trial");

    assert_eq!(
        trial.exempt,
        vec![
            PathBuf::from("/bin/ps"),
            PathBuf::from("/usr/bin/top"),
            renderer
        ]
    );
    assert_eq!(trial.protected_bundles, vec![bundle.clone()]);

    // The engine's own shell snapshots stay readable without being listed.
    let home = root_path.join("engine-home");
    let with_home = Trial::from_lookup(
        lookup(&[
            (DENY, text(&private)),
            (BROWSERS, String::new()),
            ("CODEX_HOME", text(&home)),
        ]),
        |_| true,
    )
    .expect("trial");
    assert_eq!(with_home.allow_read, vec![home.join("shell_snapshots")]);

    // A bundle with no qualifying helper is neither exempted nor touched.
    let none = Trial::from_lookup(
        lookup(&[(DENY, text(&private)), (BROWSERS, text(&bundle))]),
        |_| false,
    )
    .expect("trial");
    assert_eq!(none.exempt.len(), 2);
    assert_eq!(none.protected_bundles, Vec::<PathBuf>::new());
}

#[test]
fn the_profile_names_every_exemption_exactly_and_escapes_what_it_quotes() {
    let trial = Trial {
        deny: vec![PathBuf::from("/data/pro\"file")],
        allow: vec![PathBuf::from("/data/pro\"file/worktree")],
        allow_read: vec![PathBuf::from("/data/pro\"file/bin")],
        protected_bundles: vec![PathBuf::from("/Applications/B.app")],
        exempt: vec![
            PathBuf::from("/bin/ps"),
            PathBuf::from("/Applications/B.app/h"),
        ],
    };
    assert_eq!(
        trial.profile(),
        concat!(
            "(version 1)\n",
            "(allow default)\n",
            "(deny file-read* file-write* (subpath \"/data/pro\\\"file\"))\n",
            "(allow file-read* file-write* (subpath \"/data/pro\\\"file/worktree\"))\n",
            "(allow file-read* (subpath \"/data/pro\\\"file/bin\"))\n",
            "(allow process-exec* (literal \"/bin/ps\") (literal \"/Applications/B.app/h\") (with no-sandbox))\n",
            "(deny file-write* (subpath \"/Applications/B.app\"))\n",
        )
    );
    assert!(!trial.profile().contains("regex"));
    let wrapped = trial.wrap(vec!["echo".to_string(), "hi".to_string()]);
    assert_eq!(wrapped[0], "/usr/bin/sandbox-exec");
    assert_eq!(wrapped[1], "-p");
    assert_eq!(&wrapped[3..], ["--", "echo", "hi"]);
}

/// The real thing: a command wrapped by the trial cannot read or change a
/// closed root, can use what is left open inside it, and can still list
/// processes.
#[test]
fn a_wrapped_command_is_kept_out_of_closed_roots_and_nothing_else() {
    let root = tempfile::tempdir().expect("tempdir");
    let root_path = root.path().canonicalize().expect("canonical");
    let private = root_path.join("private");
    let open = private.join("worktree");
    let readable = private.join("bin");
    let outside = root_path.join("project");
    for directory in [&open, &readable, &outside] {
        std::fs::create_dir_all(directory).expect("mkdir");
    }
    std::fs::write(private.join("record.json"), "private needle").expect("write");
    std::fs::write(open.join("main.rs"), "open needle").expect("write");
    std::fs::write(readable.join("tool"), "readable needle").expect("write");
    std::fs::write(outside.join("notes.md"), "outside needle").expect("write");

    let trial = Trial::from_lookup(
        lookup(&[
            (DENY, text(&private)),
            (ALLOW, text(&open)),
            (ALLOW_READ, text(&readable)),
            (BROWSERS, String::new()),
        ]),
        |_| true,
    )
    .expect("trial");
    let run = |script: &str| {
        let wrapped = trial.wrap(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            script.to_string(),
        ]);
        let output = Command::new(&wrapped[0])
            .args(&wrapped[1..])
            .output()
            .expect("sandbox-exec runs");
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    };
    let at = |path: &Path| format!("'{}'", path.display());

    let (ok, out) = run(&format!("cat {}", at(&private.join("record.json"))));
    assert_eq!((ok, out.contains("private needle")), (false, false));
    let (ok, _) = run(&format!("echo x > {}", at(&private.join("new.json"))));
    assert!(!ok);
    assert!(!private.join("new.json").exists());
    let (ok, out) = run(&format!("ls {}", at(&private)));
    assert_eq!((ok, out.contains("record.json")), (false, false));

    let (ok, out) = run(&format!(
        "cat {} && echo changed > {}",
        at(&open.join("main.rs")),
        at(&open.join("main.rs"))
    ));
    assert_eq!((ok, out.contains("open needle")), (true, true));
    assert_eq!(
        std::fs::read_to_string(open.join("main.rs")).expect("read"),
        "changed\n"
    );

    let (ok, out) = run(&format!("cat {}", at(&readable.join("tool"))));
    assert_eq!((ok, out.contains("readable needle")), (true, true));
    let (ok, _) = run(&format!("echo x > {}", at(&readable.join("tool"))));
    assert!(!ok);

    let (ok, out) = run(&format!(
        "cat {} && echo more >> {}",
        at(&outside.join("notes.md")),
        at(&outside.join("notes.md"))
    ));
    assert_eq!((ok, out.contains("outside needle")), (true, true));

    let (ok, out) = run("/bin/ps -p $$ -o pid=");
    assert!(ok, "ps runs outside the profile");
    assert!(!out.trim().is_empty());
}

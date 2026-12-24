//! Two processes and one data folder. This test starts itself a second time to be the other one.

#[path = "common/seccomp.rs"]
mod seccomp;

use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
};

use kyvault_core::{cache::Store, error::Error};
use seccomp::{Answer, Rule};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kyvault-lock-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Not a test of its own: the other process. It says what came of opening the folder, and waits.
#[test]
#[ignore = "run by the other tests"]
fn another_process() {
    let Ok(d) = std::env::var("KYVAULT_TEST_FOLDER") else {
        return;
    };
    let answer = match std::env::var("KYVAULT_TEST_LOCKS").as_deref() {
        Ok("none") => Some(libc::EOPNOTSUPP),
        // Says yes to everybody.
        Ok("empty") => Some(0),
        _ => None,
    };
    if let Some(e) = answer {
        seccomp::install(&[Rule {
            call: libc::SYS_flock,
            argument: None,
            answer: Answer::Error(e),
        }]);
    }
    let store = Store::open(Path::new(&d));
    let said = match &store {
        Ok(_) => "has it".to_owned(),
        Err(e) => e.to_json().to_string(),
    };
    println!("\nSAYS {said}");
    if store.is_ok() {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

fn start(d: &Path, locks: &str) -> (Child, BufReader<ChildStdout>, String) {
    let mut app = Command::new(std::env::current_exe().expect("this test"))
        .args(["another_process", "--exact", "--ignored", "--nocapture"])
        .env("KYVAULT_TEST_FOLDER", d)
        .env("KYVAULT_TEST_LOCKS", locks)
        .stdout(Stdio::piped())
        .spawn()
        .expect("starts");
    let mut out = BufReader::new(app.stdout.take().expect("output"));
    let mut line = String::new();
    while !line.starts_with("SAYS ") {
        line.clear();
        assert_ne!(
            out.read_line(&mut line).expect("reads"),
            0,
            "it said nothing"
        );
    }
    let said = line["SAYS ".len()..].trim().to_owned();
    (app, out, said)
}

#[test]
fn one_process_has_the_folder_until_it_ends_or_is_killed() {
    let d = dir("one");
    let (mut first, _out, said) = start(&d, "");
    assert_eq!(said, "has it");
    assert_eq!(Store::open(&d).err(), Some(Error::InUse));
    let (mut second, _, said) = start(&d, "");
    assert_eq!(said, r#"{"code":"in_use"}"#);
    second.wait().expect("ends");
    first.kill().expect("kills");
    first.wait().expect("ends");
    let mine = Store::open(&d).expect("free again");
    let (mut third, _, said) = start(&d, "");
    assert_eq!(said, r#"{"code":"in_use"}"#);
    third.wait().expect("ends");
    drop(mine);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_folder_without_locks_that_work_is_not_used() {
    let d = dir("none");
    for locks in ["none", "empty"] {
        let (mut app, _, said) = start(&d, locks);
        app.wait().expect("ends");
        let said: serde_json::Value = serde_json::from_str(&said).expect("json");
        assert_eq!(
            (&said["code"], &said["message"], &said["path"]),
            (&"folder".into(), &"no_locks".into(), &d.to_str().into()),
            "{locks}"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

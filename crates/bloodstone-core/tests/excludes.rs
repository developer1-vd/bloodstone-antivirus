//! Own file (own process): the test changes the current directory.
use bloodstone_core::{Scanner, SignatureDb};
use std::fs;
use std::path::Path;

fn sc() -> Scanner {
    Scanner::new(SignatureDb::default())
}

#[test]
fn relative_excludes_match() {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir_all(d.path().join("skip")).unwrap();
    fs::write(d.path().join("skip").join("a.txt"), b"hello").unwrap();
    let mut s = sc();
    s.exclude.push(d.path().join("skip"));
    assert_eq!(s.walk(d.path()).count(), 0);
    // The same folder written relative to the current directory.
    let cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(d.path()).unwrap();
    let mut s = sc();
    s.exclude.push("skip".into());
    let n = s.walk(Path::new(".")).count();
    std::env::set_current_dir(cwd).unwrap();
    assert_eq!(n, 0);
}

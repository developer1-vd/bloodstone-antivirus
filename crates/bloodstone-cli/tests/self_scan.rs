//! BloodStone must not detect itself. Its binaries embed the built-in rules, so if they were stored
//! as plain text the rules would match their own source (this happened in 0.0.3, published as 0.3.0).
use bloodstone_core::engine::{Scanner, Verdict};
use bloodstone_core::signatures::SignatureDb;
use std::path::Path;

#[test]
fn own_binary_is_clean() {
    let exe = Path::new(env!("CARGO_BIN_EXE_bloodstone"));
    let r = Scanner::new(SignatureDb::default()).scan_file(exe);
    assert_eq!(r.verdict, Verdict::Clean, "{}: {} {:?}", exe.display(), r.threat, r.reasons);
}

#[test]
fn rule_text_is_not_stored_in_plain_text() {
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_bloodstone")).unwrap();
    for needle in [concat!("gentil", "kiwi"), concat!("EICAR-", "STANDARD"), concat!("dev/", "tcp"), concat!("sendText", "Message")] {
        assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()), "{needle} found in binary");
    }
}

#[test]
fn readme_mentioning_tools_is_not_a_threat() {
    let readme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    let r = Scanner::new(SignatureDb::default()).scan_file(&readme);
    assert_eq!(r.verdict, Verdict::Clean, "{} {:?}", r.threat, r.reasons);
}

//! Own file (own process): points BLOODSTONE_HOME at a temporary folder.
#![cfg(feature = "yara")]
use bloodstone_core::{yara, Scanner, SignatureDb, Verdict};
use std::fs;

const RULES: &str = r#"
rule Demo_Dropper : malware {
    meta:
        description = "Demo dropper marker"
        score = 80
    strings:
        $a = "BLOODSTONE-YARA-DEMO-" ascii
        $b = "PAYLOAD" ascii
    condition:
        $a and $b
}
rule Demo_Hunting : hunting {
    meta:
        description = "Worth a look"
    strings:
        $a = "odd-but-harmless-marker"
    condition:
        $a
}
"#;

#[test]
fn rules_are_imported_compiled_and_used() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("BLOODSTONE_HOME", home.path());
    let src = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();

    // No rules yet.
    assert_eq!(yara::status().rules, 0);

    // A pack with one good and one broken file: the good one is imported, the broken one reported.
    fs::write(src.path().join("demo.yar"), RULES).unwrap();
    fs::write(src.path().join("broken.yara"), "rule x { condition: nope }").unwrap();
    let (added, skipped) = yara::import(src.path()).unwrap();
    assert_eq!(added, 1);
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(skipped[0].contains("broken.yara"));
    let st = yara::status();
    assert_eq!((st.files, st.rules), (1, 2));

    let sc = Scanner::new(SignatureDb::default());
    let bad = data.path().join("drop.bin");
    fs::write(&bad, [&b"xx BLOODSTONE-YARA-DEMO-"[..], b" .. PAYLOAD"].concat()).unwrap();
    let r = sc.scan_file(&bad);
    assert_eq!((r.verdict, r.threat.as_str()), (Verdict::Infected, "YARA.Demo_Dropper"));
    assert!(r.reasons.iter().any(|x| x.contains("Demo dropper marker")));

    let meh = data.path().join("notes.txt");
    fs::write(&meh, "odd-but-harmless-marker").unwrap();
    let r = sc.scan_file(&meh);
    assert_eq!((r.verdict, r.threat.as_str()), (Verdict::Suspicious, "YARA.Demo_Hunting"));

    let fine = data.path().join("fine.txt");
    fs::write(&fine, "hello").unwrap();
    assert_eq!(sc.scan_file(&fine).verdict, Verdict::Clean);

    // A rule file holds the strings it looks for; it isn't reported as malware.
    assert_eq!(sc.scan_file(&src.path().join("demo.yar")).verdict, Verdict::Clean);

    // Removing the file removes the rules.
    yara::remove("demo.yar").unwrap();
    assert!(yara::remove("../settings.json").is_err());
    assert_eq!(yara::status().rules, 0);
    assert_eq!(Scanner::new(SignatureDb::default()).scan_file(&bad).verdict, Verdict::Clean);
}

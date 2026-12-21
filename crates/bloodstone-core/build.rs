//! Embeds `signatures/builtin.json` XOR-encoded, so the rule text (for example the Mimikatz author
//! tag or a reverse-shell pattern) never appears in BloodStone's own binaries. Otherwise BloodStone would
//! detect itself, as every antivirus would if it shipped its signatures in plain text.
use std::{env, fs, path::Path};

pub const KEY: &[u8] = b"BloodStone signature encoding";

fn main() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures/builtin.json");
    println!("cargo:rerun-if-changed={}", src.display());
    let plain = fs::read(&src).expect("signatures/builtin.json");
    let encoded: Vec<u8> = plain.iter().enumerate().map(|(i, b)| b ^ KEY[i % KEY.len()]).collect();
    fs::write(Path::new(&env::var("OUT_DIR").unwrap()).join("builtin.sig"), encoded).unwrap();
}

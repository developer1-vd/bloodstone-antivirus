//! Security utilities: password generator + strength meter, file hashing, secure delete.
use md5::Md5;
use rand::{Rng, RngExt};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

#[derive(Clone, Copy, Debug)]
pub struct PasswordOptions {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Skip look-alike characters (0/O, 1/l/I).
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        PasswordOptions { length: 20, lower: true, upper: true, digits: true, symbols: true, avoid_ambiguous: false }
    }
}

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>?/~";
const AMBIGUOUS: &str = "0O1lI|";

/// Cryptographically random password with at least one character from every chosen class.
pub fn generate_password(o: &PasswordOptions) -> Result<String, String> {
    let filt = |s: &str| -> Vec<char> { s.chars().filter(|c| !o.avoid_ambiguous || !AMBIGUOUS.contains(*c)).collect() };
    let classes: Vec<Vec<char>> = [(o.lower, LOWER), (o.upper, UPPER), (o.digits, DIGITS), (o.symbols, SYMBOLS)]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, s)| filt(s))
        .collect();
    if classes.is_empty() {
        return Err("pick at least one character type".into());
    }
    let len = o.length.clamp(classes.len().max(4), 256);
    let all: Vec<char> = classes.concat();
    let mut rng = rand::rng();
    let mut pw: Vec<char> = classes.iter().map(|c| c[rng.random_range(0..c.len())]).collect();
    while pw.len() < len {
        pw.push(all[rng.random_range(0..all.len())]);
    }
    for i in (1..pw.len()).rev() {
        pw.swap(i, rng.random_range(0..=i));
    }
    Ok(pw.into_iter().collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    VeryWeak,
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

impl Strength {
    pub fn label(self) -> &'static str {
        ["Very weak", "Weak", "Fair", "Strong", "Very strong"][self as usize]
    }
}

const COMMON: &[&str] = &[
    "password", "123456", "12345678", "qwerty", "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon",
    "football", "baseball", "abc123", "111111", "sunshine", "princess", "master", "login", "passw0rd", "starwars",
];

/// Rough entropy estimate in bits, with penalties for common passwords, repeats and sequences.
pub fn password_strength(pw: &str) -> (f64, Strength) {
    if pw.is_empty() {
        return (0.0, Strength::VeryWeak);
    }
    let lower = pw.to_lowercase();
    if COMMON.iter().any(|c| lower.contains(c)) && pw.len() < 16 {
        return (8.0, Strength::VeryWeak);
    }
    let mut pool = 0f64;
    if pw.chars().any(|c| c.is_ascii_lowercase()) { pool += 26.0; }
    if pw.chars().any(|c| c.is_ascii_uppercase()) { pool += 26.0; }
    if pw.chars().any(|c| c.is_ascii_digit()) { pool += 10.0; }
    if pw.chars().any(|c| c.is_ascii_punctuation() || c == ' ') { pool += 33.0; }
    if !pw.is_ascii() { pool += 100.0; }
    let chars: Vec<char> = pw.chars().collect();
    // Count characters that merely repeat or continue a run (aaa, abc, 123) at a fraction of full value.
    let mut effective = 0f64;
    for i in 0..chars.len() {
        let boring = i >= 1 && {
            let d = chars[i] as i64 - chars[i - 1] as i64;
            d == 0 || d == 1 || d == -1
        };
        effective += if boring { 0.25 } else { 1.0 };
    }
    let bits = effective * pool.max(1.0).log2();
    let s = match bits {
        b if b < 28.0 => Strength::VeryWeak,
        b if b < 40.0 => Strength::Weak,
        b if b < 60.0 => Strength::Fair,
        b if b < 90.0 => Strength::Strong,
        _ => Strength::VeryStrong,
    };
    (bits, s)
}

#[derive(Debug, Clone, Default)]
pub struct FileHashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub sha512: String,
    pub size: u64,
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// MD5, SHA-1, SHA-256 and SHA-512 of a file in one pass.
pub fn hash_file(path: &Path) -> std::io::Result<FileHashes> {
    let mut f = std::fs::File::open(path)?;
    let (mut a, mut b, mut c, mut d) = (Md5::new(), Sha1::new(), Sha256::new(), Sha512::new());
    let mut buf = vec![0u8; 1 << 20];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        a.update(&buf[..n]);
        b.update(&buf[..n]);
        c.update(&buf[..n]);
        d.update(&buf[..n]);
    }
    Ok(FileHashes { md5: hexs(&a.finalize()), sha1: hexs(&b.finalize()), sha256: hexs(&c.finalize()), sha512: hexs(&d.finalize()), size })
}

impl FileHashes {
    /// Which algorithm (if any) matches an expected hex digest, ignoring case and spaces.
    pub fn matches(&self, expected: &str) -> Option<&'static str> {
        let e: String = expected.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();
        if e.is_empty() {
            return None;
        }
        [("MD5", &self.md5), ("SHA-1", &self.sha1), ("SHA-256", &self.sha256), ("SHA-512", &self.sha512)]
            .into_iter()
            .find(|(_, h)| **h == e)
            .map(|(n, _)| n)
    }
}

/// Overwrite a file with random data `passes` times, then rename and delete it.
///
/// Note: on SSDs, copy-on-write filesystems (APFS, Btrfs) and with backups/snapshots, old copies of
/// the data may survive. Full-disk encryption is the reliable protection there.
pub fn shred_file(path: &Path, passes: u32) -> std::io::Result<()> {
    let md = std::fs::symlink_metadata(path)?;
    if !md.is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "only regular files can be shredded"));
    }
    let len = md.len();
    let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
    let mut rng = rand::rng();
    let mut buf = vec![0u8; 1 << 20];
    for _ in 0..passes.max(1) {
        f.seek(SeekFrom::Start(0))?;
        let mut left = len;
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            rng.fill_bytes(&mut buf[..n]);
            f.write_all(&buf[..n])?;
            left -= n as u64;
        }
        f.sync_all()?;
    }
    f.set_len(0)?;
    f.sync_all()?;
    drop(f);
    // Rename first so the original file name doesn't linger in the directory entry.
    let tmp = path.with_file_name(format!(".bs-{:016x}", rand::rng().random::<u64>()));
    let target = if std::fs::rename(path, &tmp).is_ok() { tmp } else { path.to_path_buf() };
    std::fs::remove_file(target)
}

//! Heuristic analysis: entropy, file-type sniffing, suspicious traits.
use aho_corasick::AhoCorasick;
use regex::bytes::Regex;
use std::path::Path;
use std::sync::OnceLock;

const MAGICS: &[(&[u8], &str)] = &[
    (b"MZ", "PE (Windows executable)"),
    (b"\x7fELF", "ELF (Linux/Android executable)"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64 (macOS executable)"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32 (macOS executable)"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"),
    (b"#!", "Script (shebang)"),
    (b"PK\x03\x04", "ZIP/APK/JAR"),
];
const EXEC_EXT: &[&str] = &["exe", "dll", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "msi", "jar", "apk", "sh", "command", "app", "pkg", "dmg", "lnk", "hta"];
const DOC_EXT: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "mp3", "mp4", "zip"];
const SCRIPT_EXT: &[&str] = &["ps1", "vbs", "js", "sh", "bat", "cmd", "php", "py"];
/// API names and packer markers, kept in the encoded rule file so they don't appear in BloodStone's
/// own binary (which would make BloodStone look suspicious to itself).
#[derive(serde::Deserialize, Default)]
struct Lists {
    #[serde(default)]
    apis: Vec<String>,
    #[serde(default)]
    packers: Vec<String>,
}
fn lists() -> &'static Lists {
    #[derive(serde::Deserialize)]
    struct File {
        #[serde(default)]
        heuristics: Lists,
    }
    static L: OnceLock<Lists> = OnceLock::new();
    L.get_or_init(|| serde_json::from_str::<File>(&crate::signatures::builtin_json()).map(|f| f.heuristics).unwrap_or_default())
}

#[derive(Default, Debug)]
pub struct Heuristic {
    pub score: u32,
    pub reasons: Vec<String>,
}
impl Heuristic {
    fn add(&mut self, pts: u32, why: impl AsRef<str>) {
        self.score += pts;
        self.reasons.push(format!("{} (+{pts})", why.as_ref()));
    }
}

pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    -counts.iter().filter(|&&c| c > 0).map(|&c| (c as f64 / n) * (c as f64 / n).log2()).sum::<f64>()
}

pub fn sniff(head: &[u8]) -> Option<&'static str> {
    MAGICS.iter().find(|(m, _)| head.starts_with(m)).map(|(_, l)| *l)
}

fn api_matcher() -> &'static AhoCorasick {
    static M: OnceLock<AhoCorasick> = OnceLock::new();
    M.get_or_init(|| AhoCorasick::new(&lists().apis).unwrap())
}
fn packer_matcher() -> &'static AhoCorasick {
    static M: OnceLock<AhoCorasick> = OnceLock::new();
    M.get_or_init(|| AhoCorasick::new(&lists().packers).unwrap())
}
fn blob_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"[A-Za-z0-9+/=]{300,}").unwrap())
}
fn obf_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)chr\(|fromcharcode|\\x[0-9a-f]{2}").unwrap())
}

/// `data` is a bounded sample of the file (its head).
pub fn analyze(path: &Path, data: &[u8]) -> Heuristic {
    let mut h = Heuristic::default();
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    let kind = sniff(&data[..data.len().min(8)]);
    let is_exec = kind.is_some_and(|k| !k.starts_with("Script") && !k.starts_with("ZIP"));

    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() >= 3 && EXEC_EXT.contains(&parts[parts.len() - 1]) && DOC_EXT.contains(&parts[parts.len() - 2]) {
        h.add(4, "double extension disguises executable");
    }
    if is_exec && DOC_EXT.contains(&ext.as_str()) {
        h.add(5, format!("{} content hidden behind '.{ext}' extension", kind.unwrap()));
    }
    if path.to_string_lossy().contains('\u{202e}') {
        h.add(5, "right-to-left override character in filename");
    }

    if is_exec {
        let ent = entropy(&data[..data.len().min(1_000_000)]);
        if ent > 7.4 {
            h.add(3, format!("very high entropy {ent:.2} (packed/encrypted)"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for m in api_matcher().find_iter(data) {
            seen.insert(lists().apis[m.pattern().as_usize()].as_str());
        }
        if seen.len() >= 3 {
            let list: Vec<_> = seen.iter().take(5).copied().collect();
            h.add((2 + seen.len() as u32).min(6), format!("suspicious API cluster: {}", list.join(", ")));
        }
        if let Some(m) = packer_matcher().find(data) {
            h.add(1, format!("packer marker {}", lists().packers[m.pattern().as_usize()]));
        }
    } else if kind.is_some_and(|k| k.starts_with("Script")) || SCRIPT_EXT.contains(&ext.as_str()) {
        let head = &data[..data.len().min(200_000)];
        if data.len() > 2000 && entropy(head) > 5.6 && blob_re().is_match(data) {
            h.add(3, "script contains very long encoded blob");
        }
        if obf_re().find_iter(head).count() > 40 {
            h.add(2, "heavy string obfuscation");
        }
    }
    h
}

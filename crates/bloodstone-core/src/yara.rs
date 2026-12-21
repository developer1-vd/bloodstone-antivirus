//! YARA rules: `.yar` / `.yara` files in BloodStone's `yara` folder are compiled once and applied to
//! every scanned file next to the built-in signatures.
//!
//! A match is a threat unless the rule's metadata rates it lower (`score` below 70, as YARA-Forge and
//! THOR rules use, or `severity` below 8, as BloodStone's own rules use) or it is tagged `hunting` /
//! `suspicious`; then it is reported for review. Files named `*.yar` / `*.yara` are not matched
//! against YARA rules: a rule file contains the very strings its rules look for.
//!
//! Rules may use the external variables common in public packs (signature-base, THOR):
//! `filename`, `filepath`, `extension` (with the dot, lower case), `filetype` and `owner`; the last
//! two are always empty.
//!
//! Built without the `yara` feature, the API stays but reports that YARA support is not included.
use std::path::{Path, PathBuf};

/// Where imported rule files live.
pub fn rules_dir() -> PathBuf {
    crate::quarantine::home_dir().join("yara")
}

pub fn is_rule_file(p: &Path) -> bool {
    p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"))
}

/// Rule files in `dir`, recursively, sorted.
pub fn rule_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = walkdir::WalkDir::new(dir).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file() && is_rule_file(e.path())).map(|e| e.into_path()).collect();
    v.sort();
    v
}

/// What loading the rule folder produced.
#[derive(Clone, Debug, Default)]
pub struct Status {
    pub files: usize,
    pub rules: usize,
    /// Files that didn't compile, with the reason. They are left out; the rest still load.
    pub errors: Vec<(PathBuf, String)>,
}

/// One rule that matched a file.
#[derive(Clone, Debug)]
pub struct Hit {
    pub rule: String,
    pub description: String,
    /// True for rules rated as a threat, false for ones to review.
    pub threat: bool,
}

pub const AVAILABLE: bool = cfg!(feature = "yara");

#[cfg(feature = "yara")]
mod imp {
    use super::*;
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, SystemTime};

    /// Compiled rules for one state of the folder. Leaked so scanners can borrow them for `'static`;
    /// they are rebuilt only when the folder's files change, which is rare.
    pub struct Compiled {
        pub rules: &'static yara_x::Rules,
        pub status: Status,
        key: Vec<(PathBuf, u64, Option<SystemTime>)>,
    }

    fn key(files: &[PathBuf]) -> Vec<(PathBuf, u64, Option<SystemTime>)> {
        files.iter().map(|f| {
            let m = std::fs::metadata(f).ok();
            (f.clone(), m.as_ref().map_or(0, |m| m.len()), m.and_then(|m| m.modified().ok()))
        }).collect()
    }

    const EXTERNALS: [&str; 5] = ["filename", "filepath", "extension", "filetype", "owner"];

    fn compiler<'a>() -> yara_x::Compiler<'a> {
        let mut c = yara_x::Compiler::new();
        for v in EXTERNALS {
            c.define_global(v, "").expect("valid external name");
        }
        c
    }

    pub fn compile(files: &[PathBuf]) -> (yara_x::Rules, Status) {
        let mut st = Status { files: files.len(), ..Default::default() };
        let mut c = compiler();
        for f in files {
            let text = match std::fs::read_to_string(f) {
                Ok(t) => t,
                Err(e) => { st.errors.push((f.clone(), e.to_string())); continue; }
            };
            // Check the file on its own first, so one bad file doesn't take the others down.
            let mut probe = compiler();
            if let Err(e) = probe.add_source(text.as_str()) {
                st.errors.push((f.clone(), first_line(&e.to_string())));
                continue;
            }
            // Each file gets its own namespace, so two packs may reuse a rule name.
            c.new_namespace(&namespace(f));
            if let Err(e) = c.add_source(text.as_str()) {
                st.errors.push((f.clone(), first_line(&e.to_string())));
            }
        }
        let rules = c.build();
        st.rules = rules.iter().count();
        (rules, st)
    }

    fn first_line(s: &str) -> String {
        s.lines().find(|l| !l.trim().is_empty()).unwrap_or(s).trim().to_string()
    }

    fn namespace(f: &Path) -> String {
        let s: String = f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        format!("f_{s}")
    }

    static CACHE: OnceLock<Mutex<Option<Arc<Compiled>>>> = OnceLock::new();

    /// The rules in [`rules_dir`], compiled, or `None` when there are no rule files.
    pub fn shared() -> Option<Arc<Compiled>> {
        let files = rule_files(&rules_dir());
        if files.is_empty() {
            return None;
        }
        let k = key(&files);
        let mut cache = CACHE.get_or_init(|| Mutex::new(None)).lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = cache.as_ref().filter(|c| c.key == k) {
            return Some(c.clone());
        }
        let (rules, status) = compile(&files);
        let c = Arc::new(Compiled { rules: Box::leak(Box::new(rules)), status, key: k });
        *cache = Some(c.clone());
        Some(c)
    }

    pub fn status() -> Status {
        shared().map(|c| c.status.clone()).unwrap_or_default()
    }

    /// A YARA scanner bound to compiled rules; one per [`crate::Scanner`].
    pub struct Matcher {
        scanner: Mutex<yara_x::Scanner<'static>>,
    }

    impl Matcher {
        pub fn new(c: &Compiled) -> Self {
            let mut s = yara_x::Scanner::new(c.rules);
            s.set_timeout(Duration::from_secs(20));
            Matcher { scanner: Mutex::new(s) }
        }

        pub fn scan(&self, path: &Path) -> Result<Vec<Hit>, String> {
            let mut s = self.scanner.lock().unwrap_or_else(|e| e.into_inner());
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let ext = path.extension().map(|e| format!(".{}", e.to_string_lossy().to_lowercase())).unwrap_or_default();
            let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()).display().to_string();
            for (k, v) in [("filename", name.as_str()), ("filepath", full.as_str()), ("extension", ext.as_str())] {
                let _ = s.set_global(k, v);
            }
            let res = s.scan_file(path).map_err(|e| e.to_string())?;
            Ok(res.matching_rules().map(|r| {
                let (mut threat, mut description) = (true, String::new());
                for (k, v) in r.metadata() {
                    match (k.to_ascii_lowercase().as_str(), v) {
                        ("description", yara_x::MetaValue::String(d)) => description = d.to_string(),
                        ("score", yara_x::MetaValue::Integer(n)) if n < 70 => threat = false,
                        ("severity", yara_x::MetaValue::Integer(n)) if n < 8 => threat = false,
                        _ => {}
                    }
                }
                if r.tags().any(|t| matches!(t.identifier().to_ascii_lowercase().as_str(), "hunting" | "suspicious")) {
                    threat = false;
                }
                Hit { rule: r.identifier().to_string(), description, threat }
            }).collect())
        }
    }
}

#[cfg(feature = "yara")]
pub use imp::{shared, status, Matcher};

#[cfg(not(feature = "yara"))]
pub fn status() -> Status {
    Status::default()
}

/// Copy a rule file, or every rule file in a folder, into [`rules_dir`]. Each file must compile.
/// Returns the number of files added and, for files left out, why.
pub fn import(src: &Path) -> Result<(usize, Vec<String>), String> {
    if !AVAILABLE {
        return Err("this build of BloodStone has no YARA support".into());
    }
    let files = if src.is_dir() { rule_files(src) } else { vec![src.to_path_buf()] };
    if files.is_empty() {
        return Err(format!("no .yar or .yara files in {}", src.display()));
    }
    let dir = rules_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut added = 0;
    #[cfg_attr(not(feature = "yara"), allow(unused_mut))]
    let mut errors: Vec<String> = vec![];
    for f in &files {
        #[cfg(feature = "yara")]
        {
            let (_, st) = imp::compile(std::slice::from_ref(f));
            if let Some((_, e)) = st.errors.first() {
                errors.push(format!("{}: {e}", f.display()));
                continue;
            }
        }
        let name = f.file_name().ok_or("not a file")?;
        let mut dest = dir.join(name);
        let mut n = 1;
        while dest.exists() && std::fs::read(&dest).ok() != std::fs::read(f).ok() {
            dest = dir.join(format!("{}-{n}.{}", f.file_stem().unwrap_or_default().to_string_lossy(), f.extension().unwrap_or_default().to_string_lossy()));
            n += 1;
        }
        std::fs::copy(f, &dest).map_err(|e| format!("{}: {e}", f.display()))?;
        added += 1;
    }
    if added == 0 {
        return Err(errors.join("\n"));
    }
    Ok((added, errors))
}

/// Delete an imported rule file by its file name.
pub fn remove(name: &str) -> Result<(), String> {
    let p = rules_dir().join(name);
    if name.contains(['/', '\\']) || !is_rule_file(&p) || !p.is_file() {
        return Err(format!("no rule file named {name}"));
    }
    std::fs::remove_file(p).map_err(|e| e.to_string())
}

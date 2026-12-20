//! Quarantine vault: files are moved and XOR-defanged, tracked with metadata for restore.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const KEY: u8 = 0xB5;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Item {
    pub id: String,
    pub original_path: PathBuf,
    pub threat: String,
    pub time: u64,
}

/// App data directory (override with `BLOODSTONE_HOME`).
pub fn home_dir() -> PathBuf {
    std::env::var_os("BLOODSTONE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("BloodStone"))
}
pub fn user_db_path() -> PathBuf {
    home_dir().join("signatures.json")
}

pub struct Quarantine {
    dir: PathBuf,
}

fn xor_copy(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut data = std::fs::read(src)?;
    data.iter_mut().for_each(|b| *b ^= KEY);
    std::fs::write(dst, data)
}

impl Quarantine {
    pub fn open(home: Option<&Path>) -> std::io::Result<Self> {
        let dir = home.map(Path::to_path_buf).unwrap_or_else(home_dir).join("quarantine");
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Quarantine { dir })
    }

    fn index(&self) -> PathBuf {
        self.dir.join("index.json")
    }
    pub fn list(&self) -> Vec<Item> {
        std::fs::read_to_string(self.index()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }
    fn save(&self, items: &[Item]) -> std::io::Result<()> {
        std::fs::write(self.index(), serde_json::to_string_pretty(items).unwrap())
    }
    fn blob(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bsq"))
    }

    pub fn add(&self, path: &Path, threat: &str) -> std::io::Result<Item> {
        let abs = std::fs::canonicalize(path)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let seed = format!("{}{}", abs.display(), now.as_nanos());
        let id: String = Sha256::digest(seed.as_bytes()).iter().take(6).map(|b| format!("{b:02x}")).collect();
        xor_copy(&abs, &self.blob(&id))?;
        std::fs::remove_file(&abs)?;
        let item = Item { id, original_path: abs, threat: threat.to_string(), time: now.as_secs() };
        let mut items = self.list();
        items.push(item.clone());
        self.save(&items)?;
        Ok(item)
    }

    fn find(&self, id: &str) -> std::io::Result<Item> {
        self.list().into_iter().find(|i| i.id == id).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, format!("no quarantined item {id}")))
    }

    pub fn restore(&self, id: &str, to: Option<&Path>) -> std::io::Result<PathBuf> {
        let it = self.find(id)?;
        let dest = to.map(Path::to_path_buf).unwrap_or(it.original_path.clone());
        if dest.exists() {
            return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, format!("{} exists", dest.display())));
        }
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        xor_copy(&self.blob(id), &dest)?;
        self.delete(id)?;
        Ok(dest)
    }

    pub fn delete(&self, id: &str) -> std::io::Result<()> {
        let it = self.find(id)?;
        let _ = std::fs::remove_file(self.blob(&it.id));
        let items: Vec<Item> = self.list().into_iter().filter(|i| i.id != it.id).collect();
        self.save(&items)
    }
}

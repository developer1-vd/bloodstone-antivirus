//! Encrypted 2FA vault: Argon2id(passphrase) -> ChaCha20-Poly1305 over the JSON account list.
use crate::totp::Account;
use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
struct VaultFile {
    version: u32,
    kdf: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

pub struct Vault {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    pub accounts: Vec<Account>,
}

pub fn default_path() -> PathBuf {
    crate::quarantine::home_dir().join("authenticator.vault")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn derive(pass: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default().hash_password_into(pass.as_bytes(), salt, key.as_mut()).map_err(|e| e.to_string())?;
    Ok(key)
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(&Key::from(*key))
}

impl Vault {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    /// Create a new, empty vault protected by `pass`.
    pub fn create(path: &Path, pass: &str) -> Result<Self, String> {
        if pass.chars().count() < 8 {
            return Err("passphrase must be at least 8 characters".into());
        }
        if path.exists() {
            return Err("a vault already exists".into());
        }
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let v = Vault { path: path.to_path_buf(), key: derive(pass, &salt)?, salt, accounts: vec![] };
        v.save()?;
        Ok(v)
    }

    pub fn unlock(path: &Path, pass: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let f: VaultFile = serde_json::from_str(&text).map_err(|_| "vault file is corrupted")?;
        let salt: [u8; 16] = unhex(&f.salt).and_then(|s| s.try_into().ok()).ok_or("vault file is corrupted")?;
        let nonce: [u8; 12] = unhex(&f.nonce).and_then(|s| s.try_into().ok()).ok_or("vault file is corrupted")?;
        let ct = unhex(&f.ciphertext).ok_or("vault file is corrupted")?;
        let key = derive(pass, &salt)?;
        let plain = Zeroizing::new(cipher(&key).decrypt(&Nonce::from(nonce), ct.as_slice()).map_err(|_| "wrong passphrase")?);
        let accounts = serde_json::from_slice(&plain).map_err(|_| "vault contents are corrupted")?;
        Ok(Vault { path: path.to_path_buf(), key, salt, accounts })
    }

    pub fn save(&self) -> Result<(), String> {
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce);
        let plain = Zeroizing::new(serde_json::to_vec(&self.accounts).unwrap());
        let ct = cipher(&self.key).encrypt(&Nonce::from(nonce), plain.as_slice()).map_err(|e| e.to_string())?;
        let f = VaultFile { version: 1, kdf: "argon2id".into(), salt: hex(&self.salt), nonce: hex(&nonce), ciphertext: hex(&ct) };
        if let Some(p) = self.path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        // Write-then-rename so a crash never leaves a half-written vault.
        let tmp = self.path.with_extension("vault.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&f).unwrap()).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())
    }

    pub fn add(&mut self, a: Account) -> Result<(), String> {
        if self.accounts.iter().any(|x| x.secret == a.secret && x.issuer == a.issuer && x.name == a.name) {
            return Err(format!("{} is already in the authenticator", a.label()));
        }
        self.accounts.push(a);
        self.save()
    }

    pub fn remove(&mut self, index: usize) -> Result<Account, String> {
        if index >= self.accounts.len() {
            return Err("no such account".into());
        }
        let a = self.accounts.remove(index);
        self.save()?;
        Ok(a)
    }

    pub fn change_passphrase(&mut self, new_pass: &str) -> Result<(), String> {
        if new_pass.chars().count() < 8 {
            return Err("passphrase must be at least 8 characters".into());
        }
        rand::rng().fill_bytes(&mut self.salt);
        self.key = derive(new_pass, &self.salt)?;
        self.save()
    }
}

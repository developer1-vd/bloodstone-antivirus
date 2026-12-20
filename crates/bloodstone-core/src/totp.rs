//! TOTP/HOTP (RFC 4226 / RFC 6238), Base32 (RFC 4648), and `otpauth://` URI parsing.
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Algorithm {
    #[default]
    SHA1,
    SHA256,
    SHA512,
}

impl Algorithm {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Some(Self::SHA1),
            "SHA256" => Some(Self::SHA256),
            "SHA512" => Some(Self::SHA512),
            _ => None,
        }
    }
    pub const ALL: [Algorithm; 3] = [Self::SHA1, Self::SHA256, Self::SHA512];
}

/// One authenticator account.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Account {
    pub issuer: String,
    pub name: String,
    /// Raw secret bytes (decoded from Base32).
    pub secret: Vec<u8>,
    #[serde(default)]
    pub algorithm: Algorithm,
    #[serde(default = "six")]
    pub digits: u32,
    #[serde(default = "thirty")]
    pub period: u64,
}
fn six() -> u32 {
    6
}
fn thirty() -> u64 {
    30
}

impl Account {
    /// Build from a Base32 secret as shown by websites ("JBSW Y3DP EHPK 3PXP").
    pub fn from_base32(issuer: &str, name: &str, secret_b32: &str) -> Result<Self, String> {
        let secret = base32_decode(secret_b32).ok_or("secret key is not valid Base32 (letters A–Z and digits 2–7)")?;
        if secret.len() < 5 {
            return Err("secret key is too short".into());
        }
        Ok(Account { issuer: issuer.trim().into(), name: name.trim().into(), secret, algorithm: Algorithm::SHA1, digits: 6, period: 30 })
    }

    pub fn code_at(&self, unix: u64) -> String {
        hotp(&self.secret, unix / self.period.max(1), self.digits, self.algorithm)
    }
    pub fn code(&self) -> String {
        self.code_at(now())
    }
    /// Seconds until the current code expires.
    pub fn remaining(&self) -> u64 {
        let p = self.period.max(1);
        p - now() % p
    }
    pub fn label(&self) -> String {
        match (self.issuer.is_empty(), self.name.is_empty()) {
            (false, false) => format!("{} ({})", self.issuer, self.name),
            (false, true) => self.issuer.clone(),
            (true, false) => self.name.clone(),
            _ => "Unnamed".into(),
        }
    }
    pub fn secret_base32(&self) -> String {
        base32_encode(&self.secret)
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn mac<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

pub fn hotp(secret: &[u8], counter: u64, digits: u32, alg: Algorithm) -> String {
    let msg = counter.to_be_bytes();
    let h = match alg {
        Algorithm::SHA1 => mac::<Hmac<sha1::Sha1>>(secret, &msg),
        Algorithm::SHA256 => mac::<Hmac<sha2::Sha256>>(secret, &msg),
        Algorithm::SHA512 => mac::<Hmac<sha2::Sha512>>(secret, &msg),
    };
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    let digits = digits.clamp(6, 10);
    let modulus = 10u64.pow(digits);
    format!("{:0width$}", bin as u64 % modulus, width = digits as usize)
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u64, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=') {
        let v = B32.iter().position(|&b| b == c.to_ascii_uppercase() as u8)? as u64;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u64, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                        continue;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse `otpauth://totp/Issuer:account?secret=...&issuer=...&algorithm=...&digits=...&period=...`.
pub fn parse_otpauth(uri: &str) -> Result<Account, String> {
    let uri = uri.trim();
    if uri.starts_with("otpauth-migration://") {
        return Err("Google Authenticator export QR codes (otpauth-migration) are not supported yet; export accounts one at a time".into());
    }
    let rest = uri.strip_prefix("otpauth://").ok_or("not an otpauth:// link")?;
    let (kind, rest) = rest.split_once('/').ok_or("malformed otpauth link")?;
    if !kind.eq_ignore_ascii_case("totp") {
        return Err(format!("only time-based (TOTP) codes are supported, got '{kind}'"));
    }
    let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
    let label = percent_decode(label);
    let (mut issuer, name) = match label.split_once(':') {
        Some((i, n)) => (i.trim().to_string(), n.trim().to_string()),
        None => (String::new(), label.trim().to_string()),
    };
    let mut acct = Account { issuer: String::new(), name, secret: vec![], algorithm: Algorithm::SHA1, digits: 6, period: 30 };
    let mut secret = None;
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let v = percent_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(v),
            "issuer" => issuer = v,
            "algorithm" => acct.algorithm = Algorithm::parse(&v).ok_or(format!("unsupported algorithm {v}"))?,
            "digits" => acct.digits = v.parse().ok().filter(|d| (6..=10).contains(d)).ok_or("digits must be 6–10")?,
            "period" => acct.period = v.parse().ok().filter(|p| *p > 0).ok_or("invalid period")?,
            _ => {}
        }
    }
    acct.issuer = issuer;
    acct.secret = base32_decode(&secret.ok_or("link has no secret")?).ok_or("secret is not valid Base32")?;
    Ok(acct)
}

/// Accept whatever a user pastes: an otpauth:// link or a bare Base32 key.
pub fn parse_input(issuer: &str, name: &str, input: &str) -> Result<Account, String> {
    if input.trim_start().starts_with("otpauth") {
        let mut a = parse_otpauth(input)?;
        if !issuer.trim().is_empty() {
            a.issuer = issuer.trim().into();
        }
        if !name.trim().is_empty() {
            a.name = name.trim().into();
        }
        Ok(a)
    } else {
        Account::from_base32(issuer, name, input)
    }
}

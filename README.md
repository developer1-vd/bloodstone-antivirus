# BloodStone

An open-source antivirus and security toolkit written in Rust. It has a desktop app and a terminal UI
for Windows, macOS and Linux, and an Android app.

![Overview](docs/gui-overview.png)

## What's inside

| Crate / folder | What it is |
|---|---|
| `crates/bloodstone-core` | Library: scan engine, quarantine, real-time watcher, scheduled scans, startup-item audit, 2FA authenticator, utilities |
| `crates/bloodstone-cli` | `bloodstone` binary: command line **and** terminal UI (ratatui) |
| `crates/bloodstone-gui` | `bloodstone-gui` binary: desktop app (egui/eframe) |
| `android/` | Android app (Kotlin): installed-app audit by APK hash and a permission risk model |

## Build

```bash
cargo build --release
```

This produces `target/release/bloodstone` (CLI + TUI) and `target/release/bloodstone-gui`.
CI builds both for Windows, macOS and Linux and uploads them as artifacts.

## Features

### Protection
- **Scan** files and folders on demand, or drop them onto the window.
- **Real-time protection**: watches chosen folders and checks new and changed files within seconds.
- **Scheduled scan**: turn on the switch and pick an interval (15 minutes to 24 hours). BloodStone scans
  right away, waits the interval, and repeats. The setting is saved and resumes on the next launch.
- **Quarantine**: threats are stored encoded so they can't run, and can be restored or deleted.
- **Startup items**: lists programs that launch at login or on a schedule (Windows Run keys and Startup
  folder, macOS LaunchAgents/Daemons, Linux autostart, systemd user units, cron, shell profiles) and
  marks entries that use techniques common in malware.

### Authenticator (2FA)
- Time-based one-time codes (TOTP, RFC 6238) for any site that supports authenticator apps, with
  SHA-1/256/512, 6–10 digits and custom periods.
- Add an account by **QR code image**: open a file, drop a screenshot onto the window, or paste one
  from the clipboard. Dark-mode (inverted) QR codes work too. You can also type the setup key or paste
  an `otpauth://` link.
- Secrets live in an encrypted vault: Argon2id key derivation and ChaCha20-Poly1305. The GUI and TUI
  lock automatically after 5 minutes of inactivity.
- Not yet supported: Google Authenticator's bulk export QR (`otpauth-migration://`). Add those
  accounts one at a time.

![Authenticator](docs/gui-authenticator.png)

### Utilities
- **Password generator** with options and a strength meter.
- **Password strength** checker (runs locally).
- **File checksums**: MD5, SHA-1, SHA-256 and SHA-512 in one pass, with a check against a published
  checksum.
- **Secure delete**: overwrites a file with random data before deleting it. On SSDs and copy-on-write
  file systems, old copies can survive; full-disk encryption is the reliable protection there.

![Utilities, light theme](docs/gui-utilities-light.png)

The GUI follows your system's light or dark setting (override with `BLOODSTONE_THEME=light|dark`).
It uses the GPU renderer (DirectX 12, Metal or Vulkan) and falls back to OpenGL by itself if that
can't start. You can force OpenGL with `BLOODSTONE_RENDERER=glow`.

## Terminal UI

```bash
bloodstone          # or: bloodstone tui
```

Tabs: `1` Scan · `2` Quarantine · `3` Startup items (Autostart) · `4` Authenticator · `5` Utilities.

| Tab | Keys |
|---|---|
| Scan | `e` edit path · `s` scan · `x` cancel · `Enter` quarantine selected · `A` scheduled scan on/off · `[` `]` interval |
| Quarantine | `r` restore · `d` delete |
| Authenticator | `Enter` unlock · `a` add (setup key or `otpauth://` link) · `i` import QR image · `c` copy · `d` delete · `l` lock |
| Utilities | `g` new password · `+`/`-` length · `y` symbols · `c` copy · `t` test a password · `h` hash a file · `v` verify · `x` secure delete |

Copying uses the terminal clipboard escape (OSC 52), which works in most modern terminals, including over SSH.

## Command line

```bash
bloodstone scan ~/Downloads -q             # scan; -q moves threats to quarantine (exit code 1 if any)
bloodstone scan . --json                   # machine-readable results
bloodstone watch ~/Downloads -q            # real-time protection in the foreground
bloodstone autoscan ~/Downloads --every 60 -q   # scan now, then every 60 minutes
bloodstone autoscan --enable --every 30    # turn on the GUI/TUI scheduled scan setting
bloodstone persistence                     # startup-item audit
bloodstone quarantine list|restore ID|delete ID
bloodstone update my-signatures.json       # merge extra hashes/patterns

bloodstone 2fa                             # show codes
bloodstone 2fa add JBSWY3DPEHPK3PXP --issuer GitHub --account me
bloodstone 2fa import qr-screenshot.png
bloodstone 2fa remove 2
bloodstone 2fa passwd

bloodstone genpass -l 24 -n 3 --no-ambiguous
bloodstone strength
bloodstone hash ubuntu.iso --expect <sha256>   # exit code 1 on mismatch
bloodstone shred secret.txt
```

The vault passphrase is asked at a hidden prompt. For scripts, set `BLOODSTONE_PASSPHRASE`. Anyone who
can read that process's environment can see it.

## How detection works

1. **SHA-256 blocklist**: exact matches against known-bad files.
2. **Signatures**: regex rules for reverse shells, PowerShell download cradles and encoded commands,
   PHP web shells, Mimikatz, VBS droppers, macOS `osascript` downloaders, ransom notes, and EICAR.
3. **Heuristics** (scored): packed or encrypted executables, executables disguised as documents,
   double extensions (`invoice.pdf.exe`), right-to-left-override filenames, suspicious API clusters,
   packer markers, and obfuscated scripts. These produce "suspicious" results for you to review.

Data lives in the OS app-data folder (`%APPDATA%\BloodStone`, `~/Library/Application Support/BloodStone`,
`~/.local/share/BloodStone`). Override it with `BLOODSTONE_HOME`.

Signature DB format:
```json
{"hashes": {"<sha256>": "Name"}, "patterns": [{"name": "X", "regex": "...", "severity": 8, "description": "..."}]}
```

## Tests

```bash
cargo test --workspace
```

Covered: the detection engine, quarantine, the real-time watcher and scheduled scans, the RFC 6238 TOTP
test vectors, `otpauth://` parsing, QR decoding (including inverted images), vault encryption and
passphrase changes, the password tools, checksums and secure delete.

## Status

This is v0.3, a foundation rather than a replacement for a commercial product. It has no kernel-level
on-access hooks (real-time protection polls watched folders), no cloud reputation feed, and the built-in
signature set is small.

What has been checked: the core tests, the CLI, the TUI and the GUI (both themes) have been run on
Linux, and the Windows and macOS builds type-check. They have not yet been run on those systems. The
Android app has not been built yet.

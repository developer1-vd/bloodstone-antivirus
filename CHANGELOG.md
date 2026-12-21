# Changelog

All notable changes to BloodStone. Dates are UTC. The website shows the same list at
https://developer1-vd.github.io/bloodstone-antivirus/changelog.html.

## 0.3.1 (not yet released)

### Fixed
- **BloodStone flagged itself.** Its own program files and README were detected as the Mimikatz
  credential-dumping tool, because the built-in rules were stored in the program as plain text and
  matched themselves. With automatic quarantine on, scanning a folder that held BloodStone could
  quarantine BloodStone. The rules are now stored encoded inside the program, BloodStone skips its
  own data folder, and the Mimikatz rule no longer fires on documents that merely mention the name.
- The release workflow no longer fails to sign the Android app when the key alias secret is blank.

### Added
- `scripts/malware-benchmark.py` measures detection against real malware samples from theZoo.
  First result: 3 of 60 families detected on desktop (5%). On Android, the app check flags 3 of
  the 4 Android families. See "How well it detects" in the README.
- A changelog page on the website, and direct download links for each platform.

## 0.3.0 (2026-12-21)

First published release, with downloads for Windows, macOS (Apple silicon and Intel), Linux and
Android.

### Added
- **Authenticator** on desktop, terminal and Android: time-based codes from a QR image (open, paste,
  drop or share a screenshot), a setup key or an `otpauth://` link. Encrypted on desktop with
  Argon2id and ChaCha20-Poly1305; on Android with a key held in the Keystore and unlocked with
  fingerprint, face or screen lock.
- **Utilities**: password generator, strength check, file checksums with a compare field, and secure
  delete on desktop.
- **Scheduled scans**: one switch and an interval from 15 minutes to 24 hours, on desktop and Android.
- **Android app rewritten** in Jetpack Compose: installed-app check, folder scanning with the
  desktop's rules, quarantine, authenticator and tools.
- Website, release builds for every platform, and checksums for each download.

### Changed
- Calmer design throughout: red only for real threats, plain wording, light and dark themes.
- Detection rules moved to one shared file used by both the desktop and Android apps.

### Fixed
- Real-time protection missed the first file added to a folder that started out empty.

## 0.2.0 (2026-12-20, not published)

- Rewritten in Rust: a shared engine, a command-line tool with a terminal app, and a desktop app.
- Real-time protection for chosen folders, quarantine, and a check of programs that start
  automatically on Windows, macOS and Linux.

## 0.1.0 (2026-12-20, not published)

- First version: a Python scan engine and command-line tool, and an Android app that checked
  installed apps by permissions and file hash.

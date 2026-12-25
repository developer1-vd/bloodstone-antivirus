# Changelog

All notable changes to BloodStone. Dates are UTC. The website shows the same list at
https://developer1-vd.github.io/bloodstone-antivirus/changelog.html.

## 0.0.5 (2026-12-25)

### Changed
- **The Windows programs no longer need the Visual C++ runtime.** The zip now runs on any Windows
  10 or 11 PC; before, BloodStone wouldn't start on PCs without the Visual C++ Redistributable
  ("vcruntime140.dll was not found").

### Added
- Packages for Windows package managers: a [Chocolatey](https://chocolatey.org) package in
  `packaging/chocolatey`, and a winget manifest submitted to Microsoft (pending review).
- A store listing for the Android app (description, icon and screenshots) for F-Droid.

## 0.0.4 (2026-12-21)

### Added
- **Full system scan** on desktop (every drive on Windows, `/` on macOS and Linux, skipping virtual
  folders such as `/proc`) and on Android (all shared storage and SD cards, after you allow "All
  files access"). In the app, the terminal app (`F`) and the command line (`bloodstone scan --full`).
- **Custom scans**: choose several files and folders and scan them together. The desktop app has a
  list with Add folders, Add files and a typed path; the terminal app takes paths separated by `;`;
  Android keeps a list of folders instead of one.
- **YARA rules** on desktop: import `.yar` files or folders of them in the app, the terminal app
  (`y`) or with `bloodstone yara import|list|remove`. Matches appear next to the built-in
  signatures; rules that rate themselves low (score under 70, hunting tag) are shown for review.
  Common external variables (`filename`, `filepath`, `extension`) are supported, so packs such as
  signature-base load as they are. The benchmark script takes `--yara` to measure a rule pack.
- **Custom title bar and app icon** in the desktop app. The bar uses the app's colours and shows
  what's running. On Windows and Linux it has its own window buttons, can be dragged and
  double-clicked, and the window resizes from any edge; on macOS the native buttons stay.
  `BLOODSTONE_SYSTEM_TITLEBAR=1` brings back the system title bar. The gem icon (matching the
  Android launcher icon) shows in the window, the taskbar or dock, and on Windows in Explorer,
  along with version details.
- Scan progress shows the file being checked.
- `scripts/malware-benchmark.py` measures detection against real malware samples from theZoo.
  First result: 3 of 60 families detected on desktop (5%). On Android, the app check flags 3 of
  the 4 Android families. See "How well it detects" in the README.
- A changelog page on the website, and direct download links for each platform.

### Fixed
- **BloodStone flagged itself.** Its own program files and README were detected as the Mimikatz
  credential-dumping tool, because the built-in rules were stored in the program as plain text and
  matched themselves. With automatic quarantine on, scanning a folder that held BloodStone could
  quarantine BloodStone. The rules are now stored encoded inside the program, BloodStone skips its
  own data folder, and the Mimikatz rule no longer fires on documents that merely mention the name.
  BloodStone also recognises its own files by hash: the running program, every 0.0.3 download (which
  newer rules would otherwise still flag) and its signature list.
- `--exclude` with a relative path (`-x target`) skipped nothing; it now matches. Excluding a folder
  also no longer stops BloodStone from skipping its own data folder.
- Long file paths in the desktop findings list pushed the quarantine button off screen.
- Ctrl+U in a terminal-app prompt typed a "u"; it now clears the line.

### Changed
- The terminal app uses ratatui 0.30.
- The release workflow no longer fails to sign the Android app when the key alias secret is blank.

## 0.0.3 (2026-12-21)

First published as 0.3.0; the programs in it still report that version number.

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

## 0.0.2 (2026-12-20, not published)

- Rewritten in Rust: a shared engine, a command-line tool with a terminal app, and a desktop app.
- Real-time protection for chosen folders, quarantine, and a check of programs that start
  automatically on Windows, macOS and Linux.

## 0.0.1 (2026-12-20, not published)

- First version: a Python scan engine and command-line tool, and an Android app that checked
  installed apps by permissions and file hash.

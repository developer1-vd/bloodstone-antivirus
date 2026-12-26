# BloodStone

An open-source antivirus and security toolkit written in Rust. It has a desktop app and a terminal UI
for Windows, macOS and Linux, and an Android app.

Website: https://developer1-vd.github.io/bloodstone-antivirus/ (served by GitHub Pages from `docs/`).

**Download:** [latest release](https://github.com/developer1-vd/bloodstone-antivirus/releases/latest) for
Windows, macOS (Apple silicon and Intel), Linux and Android.

**On Windows, with winget:**

```powershell
winget install developer1-vd.BloodStone
```

Then open a new terminal and run `bloodstone-gui` (desktop app) or `bloodstone` (terminal app and command
line). winget can be a version behind while Microsoft reviews a new release; if it doesn't find the package
yet, use the download above.

![Overview](docs/gui-overview.png)

## What's inside

| Crate / folder | What it is |
|---|---|
| `crates/bloodstone-core` | Library: scan engine, quarantine, real-time watcher, scheduled scans, startup-item audit, 2FA authenticator, utilities |
| `crates/bloodstone-cli` | `bloodstone` binary: command line **and** terminal UI (ratatui) |
| `crates/bloodstone-gui` | `bloodstone-gui` binary: desktop app (egui/eframe) |
| `android/` | Android app (Kotlin, Jetpack Compose): app and file scanning, scheduled scans, quarantine, authenticator, tools |
| `signatures/builtin.json` | Detection rules shared by the desktop engine and the Android app |

## Build

```bash
cargo build --release
```

This produces `target/release/bloodstone` (CLI + TUI) and `target/release/bloodstone-gui`.
CI builds both for Windows, macOS and Linux and uploads them as artifacts.

## Releases

Bump the version in `Cargo.toml` and `android/app/build.gradle.kts` (`versionName`, and increase
`versionCode`), then push a matching tag:

```bash
git tag v0.0.5 && git push origin v0.0.5
```

`.github/workflows/release.yml` checks the versions match the tag, builds Windows, macOS (arm64 and
x86_64), Linux and Android, and publishes a GitHub Release with the files and `SHA256SUMS.txt`.

To sign the Android APK with a stable key (needed so later versions install as updates), add these
repository secrets: `ANDROID_KEYSTORE_BASE64` (the `.jks` file, base64-encoded),
`ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and, if it differs from the keystore password,
`ANDROID_KEY_PASSWORD`. Without them the release carries a debug-signed APK.

### Chocolatey (Windows)

`packaging/chocolatey` holds a [Chocolatey](https://chocolatey.org) package. It downloads the Windows zip
from the GitHub release, checks its SHA-256, puts `bloodstone` and `bloodstone-gui` on the path and adds a
Start menu shortcut. For a new release, after the release files are uploaded:

```bash
python3 scripts/update-choco.py 0.0.5 SHA256SUMS.txt
```

Then on Windows, in `packaging/chocolatey`: `choco pack`, try it with
`choco install bloodstone --source . -y`, and publish with `choco push bloodstone.0.0.5.nupkg --source https://push.chocolatey.org/`
(needs your API key from chocolatey.org).

## Features

### Protection
- **Custom scan**: pick any mix of files and folders (or drop them onto the window) and scan them in
  one run.
- **Full system scan**: every drive on Windows, the whole disk on macOS and Linux. Virtual and system
  folders with no real files (`/proc`, `/sys`, `/dev`, macOS system volume mirrors) are skipped. Expect
  it to take a while; it can be cancelled at any time.
- **YARA rules**: add your own `.yar` / `.yara` files or whole rule packs (desktop app, terminal app
  `y`, or `bloodstone yara import`). They are checked against every scanned file next to the
  built-in signatures. A match counts as a threat unless the rule rates itself lower (a `score`
  under 70, a `severity` under 8, or a `hunting`/`suspicious` tag); then it is shown for review.
  Rules may use the `filename`, `filepath` and `extension` variables that public packs such as
  signature-base use. Files that don't compile are listed with the error and left out. YARA runs
  on [YARA-X](https://github.com/VirusTotal/yara-x); build with `--no-default-features` to leave
  it out. Not available on Android.
- **Never flags itself**: the rules are stored encoded inside the program, the running program and
  every published BloodStone build are recognised by hash, and BloodStone's data folder is skipped.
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

The window has BloodStone's own title bar in the app's colours, showing what's running (a scan, or
real-time protection). On Windows and Linux it has its own minimise, maximise and close buttons:
drag the bar to move the window, double-click it to maximise, and drag any edge to resize. On macOS
the usual traffic-light buttons stay. To use your system's title bar instead (for example with a
tiling window manager), set `BLOODSTONE_SYSTEM_TITLEBAR=1`. The app icon is drawn by
`scripts/make-icons.py`, and on Windows it is built into both `.exe` files.

## Android

![Android app](docs/android.png)

```bash
cd android
./gradlew assembleDebug          # app/build/outputs/apk/debug/app-debug.apk
./gradlew testDebugUnitTest      # unit tests and screen renders (app/build/outputs/roborazzi)
```

Needs JDK 17+ and the Android SDK (`ANDROID_HOME`). Android 8.0 (API 26) or newer.

- **Overview**: status of the last scan, **Scan now**, and the **scheduled scan** switch with an
  interval from 15 minutes to 24 hours. Turning it on scans right away, then repeats. Android may delay
  background work to save battery. A notification appears only when a scheduled scan finds something.
- **Scan**: checks installed apps (often-abused permission combinations, sideloading, known-bad APK
  hashes) and the files in the folders you choose with the system picker, using the same signatures as
  the desktop app. **Full scan** checks every file in shared storage and on SD cards; it asks once for
  "All files access" (Android 11+) or the storage permission (Android 8 to 10). Apps can be uninstalled from the result; files can be moved to quarantine, then restored
  to their folder or deleted. Optionally, threats are quarantined automatically.
- **Authenticator**: the same TOTP codes as on desktop. Add an account from a QR screenshot (pick an
  image, paste a copied image or `otpauth://` link, or share a screenshot to BloodStone from any app)
  or by typing the setup key. Accounts are encrypted with a key held in the Android Keystore, and the
  screen is unlocked with your fingerprint, face or screen lock. It locks when you leave the app, codes
  are hidden from screenshots and the recent-apps view, and copied codes are marked sensitive and
  cleared from the clipboard after 45 seconds. The vault is excluded from backups, so add your accounts
  to the new phone when you switch devices.
- **Tools**: password generator, strength check, and file checksums with a compare field. Secure delete
  is desktop-only: Android storage is encrypted, and overwriting a file on flash storage doesn't
  reliably erase the old data.

## Terminal UI

```bash
bloodstone          # or: bloodstone tui
```

Tabs: `1` Scan · `2` Quarantine · `3` Startup items (Autostart) · `4` Authenticator · `5` Utilities.

| Tab | Keys |
|---|---|
| Scan | `e` edit paths (separate several with `;`) · `s` scan · `F` full system scan · `x` cancel · `Enter` quarantine selected · `A` scheduled scan on/off · `[` `]` interval |
| Quarantine | `r` restore · `d` delete |
| Authenticator | `Enter` unlock · `a` add (setup key or `otpauth://` link) · `i` import QR image · `c` copy · `d` delete · `l` lock |
| Utilities | `g` new password · `+`/`-` length · `y` symbols · `c` copy · `t` test a password · `h` hash a file · `v` verify · `x` secure delete |

Copying uses the terminal clipboard escape (OSC 52), which works in most modern terminals, including over SSH.

## Command line

```bash
bloodstone scan ~/Downloads -q             # scan; -q moves threats to quarantine (exit code 1 if any)
bloodstone scan ~/Downloads ~/Desktop /mnt/usb   # several files and folders in one run
bloodstone scan --full                     # full system scan (all drives on Windows, / elsewhere)
bloodstone scan . --json                   # machine-readable results (with --full: findings only)
bloodstone watch ~/Downloads -q            # real-time protection in the foreground
bloodstone autoscan ~/Downloads --every 60 -q   # scan now, then every 60 minutes
bloodstone autoscan --enable --every 30    # turn on the GUI/TUI scheduled scan setting
bloodstone persistence                     # startup-item audit
bloodstone quarantine list|restore ID|delete ID
bloodstone update my-signatures.json       # merge extra hashes/patterns
bloodstone yara import rules/              # add YARA rules (a .yar file or a folder of them)
bloodstone yara list                       # installed rule files, and any that didn't compile
bloodstone yara remove gen_mimikatz.yar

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
cd android && ./gradlew testDebugUnitTest
```

Covered: the detection engine, quarantine, the real-time watcher and scheduled scans, the RFC 6238 TOTP
test vectors, `otpauth://` parsing, QR decoding (including inverted images), vault encryption and
passphrase changes, the password tools, checksums and secure delete. On Android: the same TOTP vectors,
signatures, QR decoding, vault and quarantine round trips, the app risk model, the installed-app scan
(Robolectric), and renders of every screen in light and dark themes.

## How well it detects

`scripts/malware-benchmark.py` downloads real malware samples from
[theZoo](https://github.com/ytisf/theZoo), scans them, and reports which families were caught. It
downloads live malware, so run it only in a throwaway VM or container. The samples are never run
and are deleted afterwards.

Result for 0.0.4 (December 2026), against 60 families and 391 files, mostly Windows programs plus
Linux, macOS and Android samples:

- **Desktop engine: 3 of 60 families (5%).** It caught a Linux ransomware's PHP backdoor and a
  Mimikatz build by signature, and flagged one APT loader for review by its API calls and packer.
  Ordinary compiled malware such as WannaCry, Emotet or Zeus was not detected: the built-in rules
  target scripts and a few tools, and the known-file list holds only the EICAR test file.
- **Android app check: 3 of 4 Android families.** Judged by the permissions they request, 6 of the
  7 malicious APKs would be flagged once installed. This check also flags some legitimate apps
  that use SMS or accessibility features.
- **False alarms:** none across about 6,400 ordinary files (system programs and libraries, Python's
  standard library, the Android build tools).
- **With YARA rules:** six rule files from
  [signature-base](https://github.com/Neo23x0/signature-base) (413 rules: Mimikatz, hack tools,
  web shells, generic ransomware, obfuscation) raised it to **4 of 60 families**, adding TeslaCrypt
  for review. A full system scan of a Linux machine (275,000 files) with those rules found no
  false alarms and took about 50% longer. Run the benchmark with `--yara RULES` to test a pack.

The biggest gains would come from a large rule pack (for example YARA-Forge) and a large list of
known-malware hashes (for example abuse.ch MalwareBazaar, which needs a free API key).

## Status

This is v0.3, a foundation rather than a replacement for a commercial product. It has no
kernel-level on-access hooks (real-time protection polls watched folders), no cloud reputation
feed, and, as measured above, it misses most compiled malware.

What has been checked: the core tests, the CLI, the TUI and the GUI (both themes) have been run on
Linux, and release builds for Windows and macOS are produced by CI. They have not been run on those
systems by hand. The Android app builds (debug and minified release), passes its unit tests and
lint, and its screens were rendered and reviewed; it has not yet been run on a phone or emulator.

See [CHANGELOG.md](CHANGELOG.md) for what changed in each version.

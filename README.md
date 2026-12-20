# ◆ BloodStone

Open-source antivirus written in **Rust**, with a **desktop GUI** and a **terminal UI** for
Windows, macOS and Linux, plus an **Android** app.

![Dashboard](docs/gui-dashboard.png)

## What's inside

| Crate / folder | What it is |
|---|---|
| `crates/bloodstone-core` | Scan engine library: signatures, heuristics, quarantine, real-time watcher, autostart audit |
| `crates/bloodstone-cli` | `bloodstone` binary: command line **and** TUI (ratatui) |
| `crates/bloodstone-gui` | `bloodstone-gui` binary: desktop app (egui/eframe) |
| `android/` | Android app (Kotlin): installed-app audit by APK hash + permission risk model |

## Build

```bash
cargo build --release
```

This produces `target/release/bloodstone` (CLI + TUI) and `target/release/bloodstone-gui`.
CI builds both for Windows, macOS and Linux and uploads them as artifacts.

## GUI

```bash
bloodstone-gui
```

Pages: **Dashboard** (status shield, quick scan, full scan, real-time on/off), **Scan** (findings,
details, one-click quarantine), **Real-time** (watched folders, auto-quarantine, live event log),
**Quarantine** (restore or delete), **Autostart** (persistence audit).

The GUI uses the GPU renderer (DirectX 12, Metal or Vulkan). If that can't start, it relaunches itself
with OpenGL. You can force OpenGL with `BLOODSTONE_RENDERER=glow`.

![Real-time](docs/gui-realtime.png)

## TUI

```bash
bloodstone          # or: bloodstone tui
```

`Tab` switches tabs · `e` edits the scan path · `s` starts a scan · `x` cancels it · `↑↓` selects ·
`Enter` quarantines the selected finding · `r`/`d` restores or deletes in the Quarantine tab · `q` quits.

## CLI

```bash
bloodstone scan ~/Downloads -q          # scan, quarantine infected files (exit code 1 if infected)
bloodstone scan . --json                # machine-readable output
bloodstone watch ~/Downloads -q         # real-time protection
bloodstone persistence                  # audit autostart entries
bloodstone quarantine list|restore ID|delete ID
bloodstone update my-signatures.json    # merge extra hashes/patterns
```

## How detection works

1. **SHA-256 blocklist**: exact matches against known-bad files.
2. **Signatures**: regex rules for reverse shells, PowerShell download cradles and encoded commands,
   PHP web shells, Mimikatz, VBS droppers, macOS `osascript` downloaders, ransom notes, and EICAR.
3. **Heuristics** (scored): packed or encrypted executables (entropy), executables disguised as documents,
   double extensions (`invoice.pdf.exe`), right-to-left-override filenames, suspicious Windows/Linux API
   clusters, packer markers, and obfuscated scripts.

Quarantined files are XOR-encoded so they can't run, and are kept with metadata so they can be restored.
Data lives in the OS app-data folder (`%APPDATA%\BloodStone`, `~/Library/Application Support/BloodStone`,
`~/.local/share/BloodStone`). Set `BLOODSTONE_HOME` to override.

Signature DB format:
```json
{"hashes": {"<sha256>": "Name"}, "patterns": [{"name": "X", "regex": "...", "severity": 8, "description": "..."}]}
```

## Android

Open `android/` in Android Studio. The app audits installed apps by APK hash and by a permission risk
model (accessibility + SMS + overlay combinations, sideloading, device admin, …), and offers one-tap
uninstall.

## Tests

```bash
cargo test --workspace
```

## Status

This is v0.2, a foundation rather than a replacement for a commercial product. It has no kernel-level
on-access hooks (real-time protection polls watched folders), no cloud reputation feed, and the built-in
signature set is small.

What has been checked: the core tests, the CLI, the TUI and the GUI have been run on Linux, and the
Windows and macOS builds type-check. They have not yet been run on those systems. The Android app has
not been built yet.

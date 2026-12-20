# ◆ BloodStone

Open-source antivirus for **Windows, macOS, Linux** (Python engine + CLI) and **Android** (Kotlin app).

## Desktop (Windows / macOS / Linux)

Zero dependencies, Python 3.9+.

```bash
pip install .
bloodstone scan ~/Downloads -q          # scan, quarantine infected files
bloodstone watch ~/Downloads -q         # real-time protection
bloodstone persistence                  # audit autostart entries (Run keys, LaunchAgents, cron/systemd)
bloodstone quarantine list|restore ID|delete ID
bloodstone update my-signatures.json    # merge extra hashes/patterns
```

Detection layers: SHA-256 blocklist → regex signatures (reverse shells, PowerShell cradles, web shells,
credential tools, ransom notes, macOS osascript droppers, EICAR) → heuristics (entropy/packing,
disguised executables, double extensions, RTL-override names, suspicious API clusters, obfuscated scripts).
Exit code is `1` if anything infected was found (CI-friendly).

Signature DB format:
```json
{"hashes": {"<sha256>": "Name"}, "patterns": [{"name": "X", "regex": "...", "severity": 8, "description": "..."}]}
```

Run tests: `python3 -m unittest discover -s tests`

## Android

`android/` is a Gradle project (open in Android Studio). It audits installed apps by APK hash and a
permission risk model (accessibility + SMS + overlay combos, sideloading, device admin, …) and offers
one-tap uninstall. Risk logic is in `AppRisk.kt` with JVM unit tests.

## Status / honesty

This is a v0.1 foundation, not a replacement for a commercial product: there is no kernel-level
on-access hooking, no cloud reputation feed, and the built-in signature set is small. The desktop engine
is tested on Linux; the Windows registry and macOS plist audits and the Android app are written but have
not been run on those platforms yet.

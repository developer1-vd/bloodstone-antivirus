"""Audit autostart / persistence locations per OS and flag suspicious entries."""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List

SUSPICIOUS = re.compile(
    r"(powershell.*(-enc|-w\s*hidden|downloadstring)|mshta|wscript|cscript.*\.(vbs|js)|rundll32.*,\s*#?\w+.*http|"
    r"\\appdata\\local\\temp\\|\\users\\public\\|/tmp/|/dev/shm/|curl[^|]*\|\s*(ba)?sh|base64\s+-d|nc\s+-e|osascript.*curl)",
    re.I)


@dataclass
class Entry:
    location: str
    detail: str
    suspicious: bool


def _mk(loc: str, detail: str) -> Entry:
    return Entry(loc, detail.strip()[:300], bool(SUSPICIOUS.search(detail)))


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="ignore")
    except OSError:
        return ""


def audit() -> List[Entry]:
    out: List[Entry] = []
    home = Path.home()
    if sys.platform.startswith("win"):
        import winreg  # type: ignore
        for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            for sub in (r"Software\Microsoft\Windows\CurrentVersion\Run",
                        r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
                try:
                    with winreg.OpenKey(hive, sub) as k:
                        i = 0
                        while True:
                            try:
                                n, v, _ = winreg.EnumValue(k, i)
                            except OSError:
                                break
                            out.append(_mk(f"{hname}\\{sub}\\{n}", str(v)))
                            i += 1
                except OSError:
                    pass
        startup = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"
        if startup.is_dir():
            out += [_mk(str(startup), f.name) for f in startup.iterdir()]
    elif sys.platform == "darwin":
        for d in (home / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")):
            if d.is_dir():
                for f in d.glob("*.plist"):
                    out.append(_mk(str(f), _read(f)))
    else:
        for d in (home / ".config/autostart", home / ".config/systemd/user", Path("/etc/xdg/autostart")):
            if d.is_dir():
                for f in d.iterdir():
                    if f.is_file():
                        out.append(_mk(str(f), _read(f)))
        for f in (home / ".bashrc", home / ".profile", home / ".zshrc"):
            for line in _read(f).splitlines():
                if SUSPICIOUS.search(line):
                    out.append(_mk(str(f), line))
        for f in (Path("/etc/crontab"), *(Path("/etc/cron.d").glob("*") if Path("/etc/cron.d").is_dir() else [])):
            for line in _read(f).splitlines():
                if line.strip() and not line.startswith("#") and SUSPICIOUS.search(line):
                    out.append(_mk(str(f), line))
    return out

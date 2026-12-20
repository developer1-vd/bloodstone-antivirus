"""Built-in and user-supplied detection signatures.

Three layers: exact hashes (SHA-256), byte/regex patterns, and a JSON
database users can extend with `bloodstone update --from FILE`.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List

# Standard antivirus test file (harmless): https://www.eicar.org
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


@dataclass(frozen=True)
class PatternRule:
    name: str
    regex: "re.Pattern[bytes]"
    severity: int  # 1 (low) .. 10 (critical)
    description: str


def _r(name: str, pattern: str, severity: int, desc: str) -> PatternRule:
    return PatternRule(name, re.compile(pattern.encode(), re.I | re.S), severity, desc)


BUILTIN_PATTERNS: List[PatternRule] = [
    _r("Test.EICAR", r"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*",
       10, "EICAR antivirus test string"),
    _r("Tool.Mimikatz", r"sekurlsa::logonpasswords|gentilkiwi|mimikatz", 9,
       "Credential-dumping tool markers"),
    _r("Script.PS.DownloadCradle",
       r"(iex|invoke-expression)\s*\(?\s*\(?\s*new-object\s+net\.webclient\)?\.download(string|file)",
       8, "PowerShell download-and-execute cradle"),
    _r("Script.PS.EncodedCommand", r"powershell(\.exe)?\s+.*-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{80,}",
       7, "PowerShell with long encoded command"),
    _r("Script.Shell.ReverseShell",
       r"bash\s+-i\s+>&\s*/dev/tcp/|/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|nc(at)?\s+(-\w+\s+)*-e\s+/bin/(ba)?sh",
       9, "Reverse shell one-liner"),
    _r("Script.Shell.CurlPipeShell", r"(curl|wget)\s+[^\n|]{3,200}\|\s*(sudo\s+)?(ba|z)?sh\b", 5,
       "Remote script piped to a shell"),
    _r("Script.PHP.Webshell", r"eval\s*\(\s*(base64_decode|gzinflate|str_rot13)\s*\(|assert\s*\(\s*\$_(POST|REQUEST|GET)",
       9, "PHP web shell / obfuscated eval"),
    _r("Script.VBS.WScriptDropper", r"CreateObject\(\s*[\"']WScript\.Shell[\"']\s*\).*\.Run.*powershell",
       7, "VBScript launching PowerShell"),
    _r("Script.macOS.OsascriptCurl", r"osascript\s+-e\s+['\"]do shell script.*curl", 7,
       "AppleScript downloader (common macOS stealer technique)"),
    _r("Ransom.Note", r"your files (have been|are) encrypted.{0,200}(bitcoin|btc|monero|decrypt)", 8,
       "Ransom note text"),
    _r("Android.SMSFraud", r"SmsManager.{0,80}sendTextMessage.{0,200}premium", 6, "Premium-SMS fraud indicator"),
]


class SignatureDB:
    def __init__(self) -> None:
        self.hashes: Dict[str, str] = {EICAR_SHA256: "Test.EICAR"}
        self.patterns: List[PatternRule] = list(BUILTIN_PATTERNS)

    @classmethod
    def load(cls, path: Path | None = None) -> "SignatureDB":
        db = cls()
        if path and Path(path).exists():
            db.merge_file(Path(path))
        return db

    def merge_file(self, path: Path) -> int:
        """Merge a JSON database: {"hashes": {sha256: name}, "patterns": [{name,regex,severity,description}]}"""
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        added = 0
        for h, name in data.get("hashes", {}).items():
            h = h.lower().strip()
            if re.fullmatch(r"[0-9a-f]{64}", h):
                self.hashes[h] = str(name)
                added += 1
        for p in data.get("patterns", []):
            self.patterns.append(PatternRule(
                p["name"], re.compile(p["regex"].encode(), re.I | re.S),
                int(p.get("severity", 5)), p.get("description", "")))
            added += 1
        return added

    def save_user_db(self, path: Path) -> None:
        user_hashes = {h: n for h, n in self.hashes.items() if h != EICAR_SHA256}
        user_patterns = [
            {"name": r.name, "regex": r.regex.pattern.decode(), "severity": r.severity, "description": r.description}
            for r in self.patterns[len(BUILTIN_PATTERNS):]]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"hashes": user_hashes, "patterns": user_patterns}, indent=2), encoding="utf-8")

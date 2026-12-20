"""Heuristic analysis: entropy, file-type sniffing, suspicious traits."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

MAGICS = {
    b"MZ": "PE (Windows executable)",
    b"\x7fELF": "ELF (Linux/Android executable)",
    b"\xcf\xfa\xed\xfe": "Mach-O 64 (macOS executable)",
    b"\xce\xfa\xed\xfe": "Mach-O 32 (macOS executable)",
    b"\xca\xfe\xba\xbe": "Mach-O universal / Java class",
    b"#!": "Script (shebang)",
    b"PK\x03\x04": "ZIP/APK/JAR",
}
EXEC_EXT = {".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf",
            ".msi", ".jar", ".apk", ".sh", ".command", ".app", ".pkg", ".dmg", ".lnk", ".hta"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png",
           ".gif", ".txt", ".mp3", ".mp4", ".zip"}
SUSPICIOUS_API = [
    b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread", b"SetWindowsHookEx",
    b"NtUnmapViewOfSection", b"IsDebuggerPresent", b"URLDownloadToFile", b"WinExec",
    b"ptrace", b"LD_PRELOAD", b"/etc/shadow", b"keylog",
]
PACKERS = [b"UPX!", b"UPX0", b"MPRESS", b".aspack", b"Themida", b"VMProtect"]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def sniff(head: bytes) -> str | None:
    for magic, label in MAGICS.items():
        if head.startswith(magic):
            return label
    return None


@dataclass
class Heuristic:
    score: int = 0
    reasons: List[str] = field(default_factory=list)

    def add(self, pts: int, why: str) -> None:
        self.score += pts
        self.reasons.append(f"{why} (+{pts})")


def analyze(path: Path, data: bytes) -> Heuristic:
    """`data` is a bounded sample of the file (head, up to a few MB)."""
    h = Heuristic()
    name = path.name.lower()
    ext = path.suffix.lower()
    kind = sniff(data[:8])
    is_exec = kind is not None and not kind.startswith(("Script", "ZIP"))

    # Double extension / disguised executable: invoice.pdf.exe, or an exe pretending to be a document.
    parts = name.split(".")
    if len(parts) >= 3 and f".{parts[-1]}" in EXEC_EXT and f".{parts[-2]}" in DOC_EXT:
        h.add(4, "double extension disguises executable")
    if is_exec and ext in DOC_EXT:
        h.add(5, f"{kind} content hidden behind '{ext}' extension")
    if "\u202e" in path.name:
        h.add(5, "right-to-left override character in filename")

    if is_exec:
        ent = entropy(data[:1_000_000])
        if ent > 7.4:
            h.add(3, f"very high entropy {ent:.2f} (packed/encrypted)")
        hits = [a.decode() for a in SUSPICIOUS_API if a in data]
        if len(hits) >= 3:
            h.add(min(2 + len(hits), 6), "suspicious API cluster: " + ", ".join(hits[:5]))
        for p in PACKERS:
            if p in data[:4096] or p in data:
                h.add(1, f"packer marker {p.decode(errors='ignore')}")
                break
    elif kind and kind.startswith("Script") or ext in {".ps1", ".vbs", ".js", ".sh", ".bat", ".cmd", ".php", ".py"}:
        text_ent = entropy(data[:200_000])
        if len(data) > 2000 and text_ent > 5.6 and re.search(rb"[A-Za-z0-9+/=]{300,}", data):
            h.add(3, "script contains very long encoded blob")
        if len(re.findall(rb"chr\(|fromcharcode|\\x[0-9a-f]{2}", data[:200_000], re.I)) > 40:
            h.add(2, "heavy string obfuscation")
    return h

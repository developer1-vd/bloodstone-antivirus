"""Scan engine: hash match -> pattern match -> heuristics -> verdict."""
from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator, List, Optional

from . import heuristics
from .signatures import SignatureDB

MAX_SAMPLE = 8 * 1024 * 1024          # bytes read for pattern/heuristic analysis
MAX_FILE = 512 * 1024 * 1024          # skip files larger than this
HEURISTIC_THRESHOLD = 7               # score at/above which a file is "suspicious"

CLEAN, SUSPICIOUS, INFECTED, ERROR, SKIPPED = "clean", "suspicious", "infected", "error", "skipped"


@dataclass
class Result:
    path: Path
    verdict: str = CLEAN
    threat: str = ""
    severity: int = 0
    sha256: str = ""
    reasons: List[str] = field(default_factory=list)


class Scanner:
    def __init__(self, db: Optional[SignatureDB] = None, heuristic_threshold: int = HEURISTIC_THRESHOLD,
                 exclude: Optional[List[str]] = None) -> None:
        self.db = db or SignatureDB()
        self.threshold = heuristic_threshold
        self.exclude = [os.path.abspath(e) for e in (exclude or [])]

    def _excluded(self, p: Path) -> bool:
        s = os.path.abspath(p)
        return any(s == e or s.startswith(e + os.sep) for e in self.exclude)

    def scan_file(self, path: Path) -> Result:
        res = Result(path)
        try:
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode):
                res.verdict = SKIPPED
                return res
            if st.st_size > MAX_FILE:
                res.verdict, res.reasons = SKIPPED, ["file too large"]
                return res
            h = hashlib.sha256()
            sample = b""
            with open(path, "rb") as f:
                while chunk := f.read(1 << 20):
                    if len(sample) < MAX_SAMPLE:
                        sample += chunk[: MAX_SAMPLE - len(sample)]
                    h.update(chunk)
            res.sha256 = h.hexdigest()
        except OSError as e:
            res.verdict, res.reasons = ERROR, [str(e)]
            return res

        if res.sha256 in self.db.hashes:
            res.verdict, res.threat, res.severity = INFECTED, self.db.hashes[res.sha256], 10
            res.reasons.append("known-bad SHA-256")
            return res

        for rule in self.db.patterns:
            if rule.regex.search(sample):
                res.reasons.append(f"{rule.name}: {rule.description}")
                if rule.severity > res.severity:
                    res.severity, res.threat = rule.severity, rule.name
        if res.severity >= 8:
            res.verdict = INFECTED
            return res

        heur = heuristics.analyze(path, sample)
        res.reasons += heur.reasons
        total = heur.score + res.severity  # weak pattern hits push heuristics over the line
        if total >= self.threshold:
            res.verdict = SUSPICIOUS
            res.threat = res.threat or "Heur.Suspicious"
            res.severity = max(res.severity, min(total, 7))
        elif res.severity:
            res.verdict = SUSPICIOUS
        return res

    def walk(self, root: Path) -> Iterator[Path]:
        root = Path(root)
        if root.is_file() or root.is_symlink():
            yield root
            return
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if not self._excluded(Path(dirpath, d))]
            for fn in filenames:
                p = Path(dirpath, fn)
                if not self._excluded(p):
                    yield p

    def scan(self, root: Path, on_result: Optional[Callable[[Result], None]] = None) -> List[Result]:
        out = []
        for p in self.walk(root):
            r = self.scan_file(p)
            out.append(r)
            if on_result:
                on_result(r)
        return out

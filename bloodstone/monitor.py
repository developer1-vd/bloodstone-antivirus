"""Real-time protection: lightweight polling watcher (stdlib only, all OSes).

Scans files that are new or modified since the previous poll.
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Callable, Dict, Iterable, Tuple

from .engine import Result, Scanner


class Watcher:
    def __init__(self, scanner: Scanner, roots: Iterable[Path], interval: float = 2.0,
                 on_result: Callable[[Result], None] = lambda r: None) -> None:
        self.scanner, self.roots, self.interval, self.on_result = scanner, [Path(r) for r in roots], interval, on_result
        self._seen: Dict[str, Tuple[float, int]] = {}
        self._stop = False
        self.poll(initial=True)

    def poll(self, initial: bool = False) -> int:
        n = 0
        for root in self.roots:
            for p in self.scanner.walk(root):
                try:
                    st = p.lstat()
                except OSError:
                    continue
                sig = (st.st_mtime, st.st_size)
                if self._seen.get(str(p)) != sig:
                    self._seen[str(p)] = sig
                    if not initial:
                        n += 1
                        self.on_result(self.scanner.scan_file(p))
        return n

    def run(self) -> None:
        while not self._stop:
            time.sleep(self.interval)
            self.poll()

    def stop(self) -> None:
        self._stop = True

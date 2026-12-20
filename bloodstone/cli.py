"""BloodStone command-line interface."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import BANNER, __version__
from .engine import CLEAN, ERROR, INFECTED, SKIPPED, SUSPICIOUS, Scanner
from .monitor import Watcher
from .persistence import audit
from .quarantine import Quarantine, default_home
from .signatures import SignatureDB

RED, YEL, GRN, DIM, OFF = "\033[1;31m", "\033[33m", "\033[32m", "\033[2m", "\033[0m"
USER_DB = lambda: default_home() / "signatures.json"  # noqa: E731


def _c(code: str, s: str) -> str:
    return f"{code}{s}{OFF}" if sys.stdout.isatty() else s


def _print(r, verbose=False) -> None:
    if r.verdict == INFECTED:
        print(_c(RED, f"[INFECTED]   {r.path}  -> {r.threat}"))
    elif r.verdict == SUSPICIOUS:
        print(_c(YEL, f"[SUSPICIOUS] {r.path}  -> {r.threat or 'review'}"))
    elif r.verdict == ERROR:
        print(_c(DIM, f"[error]      {r.path}: {'; '.join(r.reasons)}"))
    elif verbose and r.verdict == CLEAN:
        print(_c(GRN, f"[clean]      {r.path}"))
    if r.verdict in (INFECTED, SUSPICIOUS):
        for reason in r.reasons:
            print(_c(DIM, f"               - {reason}"))


def cmd_scan(a) -> int:
    scanner = Scanner(SignatureDB.load(USER_DB()), a.threshold, a.exclude)
    q = Quarantine() if a.quarantine else None
    counts = {k: 0 for k in (CLEAN, SUSPICIOUS, INFECTED, ERROR, SKIPPED)}
    results = []
    t0 = time.time()
    for target in a.paths:
        if not Path(target).exists():
            print(f"bloodstone: {target}: no such file or directory", file=sys.stderr)
            return 2
        for r in scanner.scan(Path(target), lambda r: _print(r, a.verbose)):
            counts[r.verdict] += 1
            results.append(r)
            if q and r.verdict == INFECTED:
                item = q.add(r.path, r.threat)
                print(_c(RED, f"   quarantined as {item.id}"))
    if a.json:
        print(json.dumps([{"path": str(r.path), "verdict": r.verdict, "threat": r.threat,
                           "sha256": r.sha256, "reasons": r.reasons} for r in results], indent=2))
    print(f"\nScanned {sum(counts.values())} files in {time.time() - t0:.1f}s: "
          f"{counts[INFECTED]} infected, {counts[SUSPICIOUS]} suspicious, {counts[ERROR]} errors")
    return 1 if counts[INFECTED] else 0


def cmd_watch(a) -> int:
    scanner = Scanner(SignatureDB.load(USER_DB()))
    q = Quarantine() if a.quarantine else None

    def handle(r):
        _print(r)
        if q and r.verdict == INFECTED and r.path.exists():
            print(_c(RED, f"   quarantined as {q.add(r.path, r.threat).id}"))

    w = Watcher(scanner, a.paths, a.interval, handle)
    print(f"BloodStone real-time protection on: {', '.join(map(str, a.paths))}  (Ctrl+C to stop)")
    try:
        w.run()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_quarantine(a) -> int:
    q = Quarantine()
    if a.action == "list":
        for it in q.list():
            print(f"{it.id}  {time.strftime('%Y-%m-%d %H:%M', time.localtime(it.time))}  {it.threat:24} {it.original_path}")
    elif a.action == "restore":
        print("restored to", q.restore(a.id))
    elif a.action == "delete":
        q.delete(a.id)
        print("deleted", a.id)
    return 0


def cmd_persistence(a) -> int:
    entries = audit()
    for e in entries:
        print(_c(YEL if e.suspicious else DIM, f"{'[!]' if e.suspicious else '   '} {e.location}\n      {e.detail}"))
    bad = sum(e.suspicious for e in entries)
    print(f"\n{len(entries)} autostart entries, {bad} suspicious")
    return 1 if bad else 0


def cmd_update(a) -> int:
    db = SignatureDB.load(USER_DB())
    n = db.merge_file(Path(a.file))
    db.save_user_db(USER_DB()) 
    print(f"merged {n} signatures; {len(db.hashes)} hashes, {len(db.patterns)} patterns active")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="bloodstone", description="BloodStone antivirus")
    p.add_argument("--version", action="version", version=f"BloodStone {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan files or folders")
    s.add_argument("paths", nargs="+")
    s.add_argument("-q", "--quarantine", action="store_true", help="quarantine infected files")
    s.add_argument("-x", "--exclude", action="append", default=[], help="path to skip (repeatable)")
    s.add_argument("-t", "--threshold", type=int, default=7, help="heuristic sensitivity (lower = stricter)")
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_scan)

    w = sub.add_parser("watch", help="real-time protection of folders")
    w.add_argument("paths", nargs="+", type=Path)
    w.add_argument("-q", "--quarantine", action="store_true")
    w.add_argument("-i", "--interval", type=float, default=2.0)
    w.set_defaults(fn=cmd_watch)

    qq = sub.add_parser("quarantine", help="manage quarantined files")
    qq.add_argument("action", choices=["list", "restore", "delete"])
    qq.add_argument("id", nargs="?")
    qq.set_defaults(fn=cmd_quarantine)

    sub.add_parser("persistence", help="audit autostart locations").set_defaults(fn=cmd_persistence)

    u = sub.add_parser("update", help="merge a signature database (JSON)")
    u.add_argument("file")
    u.set_defaults(fn=cmd_update)

    a = p.parse_args(argv)
    if a.cmd == "quarantine" and a.action != "list" and not a.id:
        p.error("quarantine restore/delete needs an id")
    if sys.stdout.isatty() and a.cmd in ("scan", "watch"):
        print(_c(RED, BANNER))
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())

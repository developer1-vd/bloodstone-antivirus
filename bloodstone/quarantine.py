"""Quarantine vault: files are moved, XOR-defanged (so other scanners/OSes
don't execute or flag them) and tracked with metadata for restore."""
from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import List

KEY = 0xB5


def default_home() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("PROGRAMDATA", Path.home() / "AppData" / "Local"))
    elif os.uname().sysname == "Darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "BloodStone"


def _xor(src: Path, dst: Path) -> None:
    with open(src, "rb") as i, open(dst, "wb") as o:
        while chunk := i.read(1 << 20):
            o.write(bytes(b ^ KEY for b in chunk))


@dataclass
class Item:
    id: str
    original_path: str
    threat: str
    time: float


class Quarantine:
    def __init__(self, home: Path | None = None) -> None:
        self.dir = (home or default_home()) / "quarantine"
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700) if os.name != "nt" else None
        self.index = self.dir / "index.json"

    def _load(self) -> List[dict]:
        return json.loads(self.index.read_text()) if self.index.exists() else []

    def _save(self, items: List[dict]) -> None:
        self.index.write_text(json.dumps(items, indent=2))

    def add(self, path: Path, threat: str) -> Item:
        item = Item(uuid.uuid4().hex[:12], str(path.resolve()), threat, time.time())
        _xor(path, self.dir / f"{item.id}.bsq")
        path.unlink()
        self._save(self._load() + [item.__dict__])
        return item

    def list(self) -> List[Item]:
        return [Item(**d) for d in self._load()]

    def _find(self, item_id: str) -> Item:
        for it in self.list():
            if it.id == item_id:
                return it
        raise KeyError(f"no quarantined item {item_id}")

    def restore(self, item_id: str, to: Path | None = None) -> Path:
        it = self._find(item_id)
        dest = Path(to or it.original_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            raise FileExistsError(dest)
        _xor(self.dir / f"{it.id}.bsq", dest)
        self.delete(item_id)
        return dest

    def delete(self, item_id: str) -> None:
        it = self._find(item_id)
        (self.dir / f"{it.id}.bsq").unlink(missing_ok=True)
        self._save([d for d in self._load() if d["id"] != it.id])

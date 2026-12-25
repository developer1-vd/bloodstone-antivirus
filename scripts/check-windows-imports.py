#!/usr/bin/env python3
"""Fail if a Windows program needs the Visual C++ runtime DLLs.

    python scripts/check-windows-imports.py path/to/bloodstone.exe path/to/bloodstone-gui.exe

Needs `pip install pefile`. BloodStone links the C runtime statically (.cargo/config.toml),
so its programs should import only DLLs that ship with Windows.
"""
import re, sys
import pefile

RUNTIME = re.compile(r"^(vcruntime\d+(_\d+)?|msvcp\d+(_\w+)?|concrt\d+|vccorlib\d+|ucrtbase|api-ms-win-crt-.*)\.dll$", re.I)

bad = 0
for path in sys.argv[1:]:
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    dlls = sorted({e.dll.decode().lower() for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])})
    runtime = [d for d in dlls if RUNTIME.match(d)]
    print(f"{path}: {len(dlls)} DLLs" + (f", needs the C runtime: {', '.join(runtime)}" if runtime else ", none from the C runtime"))
    bad += bool(runtime)
sys.exit(1 if bad else 0)

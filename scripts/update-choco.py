#!/usr/bin/env python3
"""Point the Chocolatey package at a release.

    python3 scripts/update-choco.py 0.0.5 path/to/SHA256SUMS.txt

Sets <version> in the nuspec and the checksum of the Windows zip in the install script.
Then, on Windows: cd packaging/chocolatey && choco pack && choco push bloodstone.VERSION.nupkg
"""
import pathlib, re, sys

root = pathlib.Path(__file__).resolve().parent.parent / "packaging" / "chocolatey"
version, sums = sys.argv[1], pathlib.Path(sys.argv[2])
zip_name = f"bloodstone-{version}-windows-x86_64.zip"
sha = next((l.split()[0] for l in sums.read_text().splitlines() if l.strip().endswith(zip_name)), None)
if not sha or not re.fullmatch(r"[0-9a-f]{64}", sha):
    sys.exit(f"{zip_name} not found in {sums}")

nuspec = root / "bloodstone.nuspec"
nuspec.write_text(re.sub(r"<version>[^<]*</version>", f"<version>{version}</version>", nuspec.read_text(), count=1))
install = root / "tools" / "chocolateyinstall.ps1"
install.write_text(re.sub(r"\$checksum = '[0-9a-f]{64}'", f"$checksum = '{sha}'", install.read_text(), count=1))
print(f"bloodstone {version}: {sha}")

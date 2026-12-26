$ErrorActionPreference = 'Stop'

$version  = $env:ChocolateyPackageVersion
$toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Definition

# Set by scripts/update-choco.py from the release's SHA256SUMS.txt.
$checksum = '41dedc257cb346c832f17a093527a64532356480dec497d2d930151c5bb807c8'

Install-ChocolateyZipPackage -PackageName $env:ChocolateyPackageName `
  -Url64bit "https://github.com/developer1-vd/bloodstone-antivirus/releases/download/v$version/bloodstone-$version-windows-x86_64.zip" `
  -Checksum64 $checksum -ChecksumType64 'sha256' `
  -UnzipLocation $toolsDir

$appDir = Join-Path $toolsDir "bloodstone-$version-windows-x86_64"
$gui    = Join-Path $appDir 'bloodstone-gui.exe'

# Chocolatey puts every .exe in the package on the path. The .gui marker makes the
# bloodstone-gui shim return at once instead of holding the console open.
New-Item -ItemType File -Force -Path "$gui.gui" | Out-Null

Install-ChocolateyShortcut -ShortcutFilePath (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'BloodStone.lnk') `
  -TargetPath $gui -WorkingDirectory $appDir -IconLocation $gui -Description 'BloodStone antivirus'

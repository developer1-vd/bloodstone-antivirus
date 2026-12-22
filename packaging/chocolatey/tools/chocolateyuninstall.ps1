$ErrorActionPreference = 'Stop'

# Chocolatey removes the unpacked program and its shims itself; only the shortcut is left.
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'BloodStone.lnk'
if (Test-Path $shortcut) { Remove-Item $shortcut -Force }

# Your settings, quarantine and authenticator accounts stay in %APPDATA%\BloodStone.

<#
.SYNOPSIS
  Remove cc-deny on Windows.
.DESCRIPTION
  Deletes the cc-deny.cmd shim and, unless -KeepVenv is given, the venv in
  this checkout.

    .\uninstall.ps1
    .\uninstall.ps1 -KeepVenv
    .\uninstall.ps1 -BinDir C:\bin

  This removes the command only. Any deny rules you added stay in your
  Claude Code settings.
#>
[CmdletBinding()]
param(
  [switch]$KeepVenv,
  [string]$BinDir = (Join-Path $env:LOCALAPPDATA 'Programs\cc-deny')
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$shim = Join-Path $BinDir 'cc-deny.cmd'

if (Test-Path $shim) {
  # Only remove a shim that points back into this checkout.
  $body = Get-Content $shim -Raw
  if ($body -like "*$here*") {
    Remove-Item $shim
    Write-Host "removed $shim"
  }
  else {
    Write-Warning "$shim does not reference this checkout. Leaving it alone."
    Write-Host "  Remove it yourself if you meant to: Remove-Item `"$shim`""
    exit 1
  }
}
else {
  Write-Host "nothing to remove at $shim"
}

$venv = Join-Path $here '.venv'
if (-not $KeepVenv -and (Test-Path (Join-Path $venv 'pyvenv.cfg'))) {
  Remove-Item -Recurse -Force $venv
  Write-Host "removed $venv"
}

Write-Host ''
Write-Host 'Your deny rules are untouched -- uninstalling the command does not'
Write-Host 'unblock anything. To see what is still blocked, and clear it:'
Write-Host ''
Write-Host '  python cc_deny.py --list'
Write-Host '  python cc_deny.py --remove <path>'
Write-Host ''
Write-Host 'Or edit permissions.deny in %USERPROFILE%\.claude\settings.json by hand.'

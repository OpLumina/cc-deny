<#
.SYNOPSIS
  Remove cc-deny on Windows.
.DESCRIPTION
  Deletes the cc-deny.cmd shim and, unless -KeepVenv is given, the venv in
  the repository root.

    .\scripts\uninstall.ps1
    .\scripts\uninstall.ps1 -KeepVenv
    .\scripts\uninstall.ps1 -BinDir C:\bin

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
$root = Split-Path -Parent $here
$shim = Join-Path $BinDir 'cc-deny.cmd'

if (Test-Path $shim) {
  # Only remove a shim this checkout stamped.
  if ((Get-Content $shim -Raw) -like "*cc-deny-checkout: $root*") {
    Remove-Item $shim
    Write-Host "removed $shim"
  }
  else {
    Write-Warning "$shim was not created by this checkout. Leaving it alone."
    Write-Host "  Remove it yourself if you meant to: Remove-Item `"$shim`""
    exit 1
  }
}
else {
  Write-Host "nothing to remove at $shim"
}

$venv = Join-Path $root '.venv'
if (-not $KeepVenv -and (Test-Path (Join-Path $venv 'pyvenv.cfg'))) {
  Remove-Item -Recurse -Force $venv
  Write-Host "removed $venv"
}

Write-Host ''
Write-Host 'Your deny rules are untouched -- uninstalling the command does not'
Write-Host 'unblock anything. To see what is still blocked, and clear it:'
Write-Host ''
Write-Host '  $env:PYTHONPATH="src"; python -m cc_deny --list'
Write-Host '  $env:PYTHONPATH="src"; python -m cc_deny --remove <path>'
Write-Host ''
Write-Host 'Or edit permissions.deny in %USERPROFILE%\.claude\settings.json by hand.'

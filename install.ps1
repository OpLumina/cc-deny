<#
.SYNOPSIS
  Install cc-deny on Windows.
.DESCRIPTION
  Creates a virtualenv inside this checkout, installs the project into it,
  and writes a cc-deny.cmd shim into a per-user directory. Nothing is
  installed machine-wide and no global site-packages directory is touched.

  Run from this folder:
    .\install.ps1
    .\install.ps1 -NoVenv          # no pip; shim calls the script directly
    .\install.ps1 -BinDir C:\bin   # where to put the shim

  If PowerShell blocks the script, allow it for this user only:
    Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
#>
[CmdletBinding()]
param(
  [switch]$NoVenv,
  [string]$BinDir = (Join-Path $env:LOCALAPPDATA 'Programs\cc-deny')
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Find-Python {
  foreach ($c in @('py', 'python3', 'python')) {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if ($cmd) {
      # `py` is the launcher; ask it for 3.x explicitly.
      if ($c -eq 'py') { return @{ Exe = $cmd.Source; Args = @('-3') } }
      return @{ Exe = $cmd.Source; Args = @() }
    }
  }
  throw 'No Python found on PATH. Install Python 3.8+ from python.org or the Microsoft Store.'
}

$py = Find-Python
$venvPython = $null

if (-not $NoVenv) {
  $venv = Join-Path $here '.venv'
  & $py.Exe @($py.Args + @('-m', 'venv', $venv)) 2>$null
  $venvPython = Join-Path $venv 'Scripts\python.exe'
  if (Test-Path $venvPython) {
    # The venv's own pip, so this can never reach system packages.
    & $venvPython -m pip install --quiet --disable-pip-version-check $here
    Write-Host "installed into $venv"
  }
  else {
    Write-Warning 'Could not create a venv; falling back to a direct call -- cc-deny needs no packages.'
    $venvPython = $null
  }
}

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$shim = Join-Path $BinDir 'cc-deny.cmd'

if ($venvPython) {
  $exe = Join-Path (Split-Path -Parent $venvPython) 'cc-deny.exe'
  Set-Content -Path $shim -Encoding ASCII -Value @(
    '@echo off',
    "`"$exe`" %*"
  )
}
else {
  $script = Join-Path $here 'cc_deny.py'
  $launcher = if ($py.Args.Count) { "`"$($py.Exe)`" $($py.Args -join ' ')" } else { "`"$($py.Exe)`"" }
  Set-Content -Path $shim -Encoding ASCII -Value @(
    '@echo off',
    "$launcher `"$script`" %*"
  )
}

Write-Host "wrote $shim"

if (($env:PATH -split ';') -notcontains $BinDir) {
  Write-Host ''
  Write-Host "$BinDir is not on your PATH. Add it for your user:"
  Write-Host "  [Environment]::SetEnvironmentVariable('PATH', `"`$env:PATH;$BinDir`", 'User')"
  Write-Host '  # then open a new terminal'
}

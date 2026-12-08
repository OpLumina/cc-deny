<#
.SYNOPSIS
  Install cc-deny on Windows.
.DESCRIPTION
  Writes a cc-deny.cmd shim into a per-user directory. By default the shim
  runs the source tree: cc-deny imports only the standard library, so there
  are no packages to install and nothing for a virtualenv to isolate. Pass
  -Venv if you want pip metadata or expect to add dependencies.

  Either way the install is per-user, and no global site-packages directory
  is touched.

    .\scripts\install.ps1
    .\scripts\install.ps1 -Venv            # build a venv and install into it
    .\scripts\install.ps1 -BinDir C:\bin   # where to put the shim

  If PowerShell blocks the script, allow it for this user only:
    Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
#>
[CmdletBinding()]
param(
  [switch]$Venv,
  [switch]$NoVenv,   # accepted; running the source tree is now the default
  [string]$BinDir = (Join-Path $env:LOCALAPPDATA 'Programs\cc-deny')
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here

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

if ($Venv -and -not $NoVenv) {
  $venv = Join-Path $root '.venv'
  & $py.Exe @($py.Args + @('-m', 'venv', $venv)) 2>$null
  $candidate = Join-Path $venv 'Scripts\python.exe'
  if (Test-Path $candidate) {
    # The venv's own pip, so this can never reach system packages.
    & $candidate -m pip install --quiet --disable-pip-version-check $root
    $venvPython = $candidate
    Write-Host "installed into $venv"
  }
  else {
    Write-Warning 'Could not create a venv; falling back to the source tree -- cc-deny needs no packages.'
  }
}

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$shim = Join-Path $BinDir 'cc-deny.cmd'

if ($venvPython) {
  $exe = Join-Path (Split-Path -Parent $venvPython) 'cc-deny.exe'
  Set-Content -Path $shim -Encoding ASCII -Value @(
    '@echo off',
    ":: cc-deny-checkout: $root",
    "`"$exe`" %*"
  )
}
else {
  # A package cannot be shimmed as a single file, so put src/ on the path
  # and run the module.
  $launcher = if ($py.Args.Count) { "`"$($py.Exe)`" $($py.Args -join ' ')" } else { "`"$($py.Exe)`"" }
  Set-Content -Path $shim -Encoding ASCII -Value @(
    '@echo off',
    ":: cc-deny-checkout: $root",
    "set `"PYTHONPATH=$(Join-Path $root 'src')`"",
    "$launcher -m cc_deny %*"
  )
}

Write-Host "wrote $shim"

if (($env:PATH -split ';') -notcontains $BinDir) {
  Write-Host ''
  Write-Host "$BinDir is not on your PATH. Add it for your user:"
  Write-Host "  [Environment]::SetEnvironmentVariable('PATH', `"`$env:PATH;$BinDir`", 'User')"
  Write-Host '  # then open a new terminal'
}

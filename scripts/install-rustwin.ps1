<#
.SYNOPSIS
  Thin wrapper around the native zero-VRAM `rustwin-setup.exe` installer (single source of truth).
#>
param(
  [ValidateSet('User','Machine')] [string]$Scope = 'User',
  [string]$SourceDir = '',
  [switch]$AutoStart,
  [switch]$Quiet
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$candidates = @(
  (Join-Path $root 'target\release\rustwin-setup.exe'),
  (Join-Path $PSScriptRoot 'rustwin-setup.exe'),
  (Join-Path $root 'rustwin-setup.exe')
)
$setup = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $setup) { throw "rustwin-setup.exe not found. Build with 'cargo build --release --workspace --locked' or download RustWin-Setup-v*-win64.exe." }
$argsList = @('--install', '--scope', $Scope.ToLowerInvariant())
if ($SourceDir) {
  if ($SourceDir.Contains('"')) { throw "SourceDir must not contain quotes: $SourceDir" }
  $argsList += @('--source', "`"$SourceDir`"")
}
if ($AutoStart) { $argsList += '--autostart' }
if ($Quiet) { $argsList += '--quiet' }
$p = Start-Process -FilePath $setup -ArgumentList $argsList -Wait -PassThru
exit $p.ExitCode

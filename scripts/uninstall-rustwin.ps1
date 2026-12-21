<#
.SYNOPSIS
  Thin wrapper around the native zero-VRAM `rustwin-setup.exe --uninstall` (0-diff single source of truth).
#>
param(
  [ValidateSet('User','Machine')] [string]$Scope = 'User',
  [switch]$Quiet
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$targetSetup = if ($Scope -eq 'Machine') {
  Join-Path $env:ProgramFiles 'RustWin\rustwin-setup.exe'
} else {
  Join-Path $env:LOCALAPPDATA 'RustWin\rustwin-setup.exe'
}
# Prefer an external setup stub (repo build) over `$targetSetup` so uninstall completes synchronously.
$candidates = @((Join-Path $root 'target\release\rustwin-setup.exe'), (Join-Path $root 'rustwin-setup.exe'), $targetSetup)
$setup = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $setup) { throw "rustwin-setup.exe not found for $Scope uninstall." }
$argsList = @('--uninstall', '--scope', $Scope.ToLowerInvariant())
if ($Quiet) { $argsList += '--quiet' }
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $setup
$psi.Arguments = ($argsList -join ' ')
$psi.UseShellExecute = $false
$p = [System.Diagnostics.Process]::Start($psi)
if (-not $p) { throw "Failed to start $setup" }
if ($Quiet) {
  if (-not $p.WaitForExit(120000)) {
    try { $p.Kill() } catch {}
    throw "rustwin-setup.exe --uninstall timed out after 120 seconds."
  }
} else {
  $p.WaitForExit()
}
exit $p.ExitCode

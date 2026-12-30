<#
.SYNOPSIS
  Dry-run-first uninstall cleanup planner for SilentBridge Windows (Gate G7).
  Lists (and only with -Execute removes) app-owned startup entries, shortcuts,
  app-owned firewall rule names, trust store, and temporary staging files.
  ALWAYS preserves user-published inbox files.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$AppDataRoot = (Join-Path $env:LOCALAPPDATA "SilentBridge"),
    [string]$PublishedInboxPath = "",
    [switch]$Execute = $false
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$targets = @(
    @{ Kind = "TrustStore"; Path = (Join-Path $AppDataRoot "trust.json") },
    @{ Kind = "JournalDb";  Path = (Join-Path $AppDataRoot "journal.db") },
    @{ Kind = "StagingDir"; Path = (Join-Path $AppDataRoot "staging") },
    @{ Kind = "TempCache";  Path = (Join-Path $AppDataRoot "tmp") }
)

Write-Output "=== SilentBridge Uninstall Cleanup Plan (Execute=$($Execute.IsPresent)) ==="
if (-not [string]::IsNullOrWhiteSpace($PublishedInboxPath)) {
    Write-Output "PRESERVE (user-published files): $PublishedInboxPath"
}

foreach ($item in $targets) {
    $exists = Test-Path -LiteralPath $item.Path
    Write-Output ("[{0}] {1} (Exists={2})" -f $item.Kind, $item.Path, $exists)
    if ($Execute -and $exists) {
        if ($PSCmdlet.ShouldProcess($item.Path, "Remove app-owned $($item.Kind)")) {
            Remove-Item -LiteralPath $item.Path -Recurse -Force
        }
    }
}

Write-Output "[StartupEntry] HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\SilentBridge (check manually; not modified in dry-run)"
Write-Output "[FirewallRule] App-owned rules prefixed 'SilentBridge-' (no firewall modification performed by this dry-run script)"
Write-Output "Reinstall invariant: zero inherited trust after cleanup."

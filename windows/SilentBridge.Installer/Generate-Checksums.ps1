<#
.SYNOPSIS
  Read-only SHA-256 checksum & dependency notice manifest generator for future release artifacts.
  Never signs, publishes, or alters OS state.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ArtifactDir,
    [string]$OutputFile = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ArtifactDir)) {
    throw "ArtifactDir not found: $ArtifactDir"
}

$files = Get-ChildItem -LiteralPath $ArtifactDir -File -Recurse | Sort-Object FullName
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("# SilentBridge SHA-256 Release Checksums")
$lines.Add("# Generated: $([DateTimeOffset]::UtcNow.ToString('o'))")
foreach ($f in $files) {
    $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $rel = $f.FullName.Substring((Resolve-Path $ArtifactDir).Path.Length).TrimStart('\', '/')
    $lines.Add("$hash  $rel")
}

if ([string]::IsNullOrWhiteSpace($OutputFile)) {
    $lines | Write-Output
} else {
    $lines | Set-Content -LiteralPath $OutputFile -Encoding UTF8
    Write-Output "Wrote $($files.Count) checksums to $OutputFile"
}

#requires -Version 7.0
<#
.SYNOPSIS
    Build a filesystem MAC-time (modify/access/create) timeline for triage.
.DESCRIPTION
    Walks a path and emits a timeline sorted by most-recently-modified, the
    classic "what changed around the time of the incident" view. Output as CSV
    (for Timeline Explorer / Excel) or JSON. Read-only.
.PARAMETER Path
    Root path to walk. Required.
.PARAMETER Top
    Limit to the N most-recently-modified entries (0 = all). Default 500.
.PARAMETER Format
    csv | json  (default csv)
.EXAMPLE
    ./Build-Timeline.ps1 -Path /var/www -Top 200 -Format csv > timeline.csv
.NOTES
    Author : Anthony Harwelik <aharwelik@gmail.com>  https://github.com/aharwelik
    License: MIT
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [int]$Top = 500,
    [ValidateSet('csv','json')][string]$Format = 'csv'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Path)) { Write-Error "path not found: $Path"; exit 2 }

$rows = [System.Collections.Generic.List[object]]::new()
Get-ChildItem -Path $Path -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
    $rows.Add([pscustomobject]@{
        Modified = $_.LastWriteTimeUtc.ToString('o')
        Accessed = $_.LastAccessTimeUtc.ToString('o')
        Created  = $_.CreationTimeUtc.ToString('o')
        SizeBytes = $_.Length
        Path = $_.FullName
    })
}

$sorted = $rows | Sort-Object Modified -Descending
if ($Top -gt 0) { $sorted = $sorted | Select-Object -First $Top }
$sorted = @($sorted)

switch ($Format) {
    'json' { [pscustomobject]@{ tool='Build-Timeline'; root=$Path; count=$sorted.Count; entries=$sorted } | ConvertTo-Json -Depth 5 }
    default { if ($sorted.Count -gt 0) { $sorted | ConvertTo-Csv -NoTypeInformation } else { 'Modified,Accessed,Created,SizeBytes,Path' } }
}

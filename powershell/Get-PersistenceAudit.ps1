#requires -Version 7.0
<#
.SYNOPSIS
    Enumerate common persistence mechanisms (read-only) for incident triage.
.DESCRIPTION
    Surfaces the autostart / persistence locations attackers abuse, adapting to
    the host OS:
      Windows : Run/RunOnce registry keys, scheduled tasks, auto-start services,
                Startup folder.
      macOS   : LaunchAgents / LaunchDaemons, user crontab.
      Linux   : enabled systemd unit files, cron directories.
    Reads only -- nothing is changed. Returns objects (or JSON via -AsJson).
.PARAMETER AsJson
    Emit JSON instead of objects.
.EXAMPLE
    ./Get-PersistenceAudit.ps1 -AsJson
.NOTES
    Author : Anthony Harwelik <aharwelik@gmail.com>  https://github.com/aharwelik
    License: MIT
#>
[CmdletBinding()]
param([switch]$AsJson)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

$items = [System.Collections.Generic.List[object]]::new()
function Add-Item { param($Type,$Name,$Source) $items.Add([pscustomobject]@{ Type=$Type; Name="$Name"; Source="$Source" }) }

if ($IsWindows) {
    $runKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    )
    foreach ($k in $runKeys) {
        if (Test-Path $k) {
            (Get-ItemProperty $k).PSObject.Properties |
                Where-Object { $_.Name -notmatch '^PS' } |
                ForEach-Object { Add-Item 'registry-run' $_.Name "$k => $($_.Value)" }
        }
    }
    Get-ScheduledTask | ForEach-Object { Add-Item 'scheduled-task' $_.TaskName $_.TaskPath }
    Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' } |
        ForEach-Object { Add-Item 'service-auto' $_.Name $_.PathName }
    $startup = [Environment]::GetFolderPath('Startup')
    if ($startup -and (Test-Path $startup)) { Get-ChildItem $startup | ForEach-Object { Add-Item 'startup-folder' $_.Name $_.FullName } }
}
elseif ($IsMacOS) {
    foreach ($dir in @("$HOME/Library/LaunchAgents", '/Library/LaunchAgents', '/Library/LaunchDaemons')) {
        if (Test-Path $dir) { Get-ChildItem -Path $dir -Filter *.plist | ForEach-Object { Add-Item 'launchd' $_.Name $_.FullName } }
    }
    $cron = (& crontab -l 2>$null)
    if ($cron) { $cron | Where-Object { $_ -and $_ -notmatch '^\s*#' } | ForEach-Object { Add-Item 'cron' 'user-crontab' $_ } }
}
else {
    $units = (& systemctl list-unit-files --state=enabled 2>$null)
    if ($units) { $units | Select-Object -Skip 1 | Where-Object { $_ -match '\.(service|timer)' } | ForEach-Object { Add-Item 'systemd-enabled' ($_ -split '\s+')[0] 'systemctl' } }
    foreach ($dir in @('/etc/cron.d','/etc/cron.daily','/etc/cron.hourly')) {
        if (Test-Path $dir) { Get-ChildItem $dir -File | ForEach-Object { Add-Item 'cron' $_.Name $_.FullName } }
    }
    $cron = (& crontab -l 2>$null)
    if ($cron) { $cron | Where-Object { $_ -and $_ -notmatch '^\s*#' } | ForEach-Object { Add-Item 'cron' 'user-crontab' $_ } }
}

if ($AsJson) {
    [pscustomobject]@{ tool='Get-PersistenceAudit'; os=$PSVersionTable.OS; count=$items.Count; items=$items } | ConvertTo-Json -Depth 5
} else { $items }

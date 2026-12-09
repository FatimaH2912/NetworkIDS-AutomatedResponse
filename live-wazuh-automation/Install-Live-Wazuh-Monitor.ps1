# Run once from an elevated PowerShell window.
# Adds a wildcard monitored log location so each demo run can create a fresh file,
# avoiding the file-lock problem caused by appending to a file currently tailed by Wazuh.
$ErrorActionPreference = 'Stop'

$configPath = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\ossec.conf'
if (-not (Test-Path -LiteralPath $configPath)) {
    throw "Wazuh agent config not found: $configPath"
}

$backupPath = "$configPath.networkids-live-backup"
if (-not (Test-Path -LiteralPath $backupPath)) {
    Copy-Item -LiteralPath $configPath -Destination $backupPath
}

$configText = Get-Content -LiteralPath $configPath -Raw
$location = 'C:\ProgramData\NetworkIDS\idsprobe-*.log'

if ($configText -notlike "*$location*") {
    $block = @"
  <localfile>
    <location>$location</location>
    <log_format>syslog</log_format>
  </localfile>
"@
    if ($configText -notmatch '</ossec_config>') {
        throw 'Could not find the closing </ossec_config> tag.'
    }
    $configText = $configText -replace '</ossec_config>', ($block + "`r`n</ossec_config>")
    [System.IO.File]::WriteAllText(
        $configPath,
        $configText,
        ([System.Text.UTF8Encoding]::new($false))
    )
}

New-Item -ItemType Directory -Force -Path 'C:\ProgramData\NetworkIDS' | Out-Null
Restart-Service -Name WazuhSvc -Force
Start-Sleep -Seconds 5
Write-Host 'Wazuh agent is now configured to monitor each idsprobe-*.log demo file.' -ForegroundColor Green
Write-Host "Backup: $backupPath"

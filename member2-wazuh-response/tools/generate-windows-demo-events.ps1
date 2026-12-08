
# Generate harmless IDS sample log records
$ErrorActionPreference = 'Stop'

$logPath = 'C:\ProgramData\NetworkIDS\idsprobe.log'

$directory = Split-Path $logPath -Parent
New-Item -ItemType Directory -Force -Path $directory | Out-Null

if (-not (Test-Path $logPath)) {
    New-Item -ItemType File -Force -Path $logPath | Out-Null
}

$sourceIp = '198.51.100.23'
$targetIp = '192.0.2.20'

$ports = @(
    21, 22, 23, 25, 53, 80, 110, 135,
    139, 143, 443, 445, 993, 1433, 3306, 3389
)

$sourcePort = 51000

foreach ($port in $ports) {
    $sourcePort++

    $line = "IDSPROBE: SRC=$sourceIp DST=$targetIp PROTO=TCP SPT=$sourcePort DPT=$port SYN"

    [System.IO.File]::AppendAllText(
    $logPath,
    $line + [Environment]::NewLine,
    [System.Text.Encoding]::ASCII
)

    Start-Sleep -Milliseconds 250
}

Write-Host "Sample records generated successfully."
Write-Host "Log file: $logPath"
Write-Host "Total records: $($ports.Count)"

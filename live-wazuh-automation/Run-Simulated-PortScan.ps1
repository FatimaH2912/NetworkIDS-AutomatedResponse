# Harmless IDS simulation: writes log records only; sends no network traffic.
$ErrorActionPreference = 'Stop'

$directory = 'C:\ProgramData\NetworkIDS'
New-Item -ItemType Directory -Force -Path $directory | Out-Null

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$logPath = Join-Path $directory "idsprobe-$stamp.log"
$hostName = $env:COMPUTERNAME
$now = Get-Date
$syslogStamp = '{0} {1} {2}' -f `
    $now.ToString('MMM', [Globalization.CultureInfo]::InvariantCulture), `
    $now.Day.ToString().PadLeft(2, ' '), `
    $now.ToString('HH:mm:ss')

# TEST-NET documentation addresses; these are not real target/source hosts.
$sourceIp = '198.51.100.25'
$targetIp = '192.0.2.20'
$ports = @(21,22,23,25,53,80,110,135,139,143,443,445,993,1433,3306,3389)

$lines = [System.Collections.Generic.List[string]]::new()
$sourcePort = 53000

foreach ($port in $ports) {
    $sourcePort++
    $lines.Add(
        "$syslogStamp $hostName IDSPROBE: SRC=$sourceIp DST=$targetIp PROTO=TCP SPT=$sourcePort DPT=$port SYN"
    )
}

[System.IO.File]::WriteAllLines(
    $logPath,
    $lines,
    ([System.Text.UTF8Encoding]::new($false))
)

Write-Host "Created $($lines.Count) harmless IDS records:" -ForegroundColor Green
Write-Host $logPath
Write-Host 'No network traffic was sent. Wazuh should process this new file automatically.'

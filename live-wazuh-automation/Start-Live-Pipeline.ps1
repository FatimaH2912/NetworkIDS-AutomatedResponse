$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root 'member4-backend'
$Analytics = Join-Path $Root 'member3-analytics-evaluation'
$Dashboard = Join-Path $Root 'member5-dashboard'

foreach ($folder in @($Analytics, $Backend, $Dashboard)) {
    if (-not (Test-Path -LiteralPath (Join-Path $folder 'node_modules'))) {
        throw 'Dependencies are missing. Run .\live-wazuh-automation\Setup-Live-Demo.ps1 once first.'
    }
}
if (-not (Test-Path -LiteralPath (Join-Path $Backend '.env'))) {
    throw 'Backend .env is missing. Run .\live-wazuh-automation\Setup-Live-Demo.ps1 first.'
}

$dockerNames = docker ps --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop is not available. Start Docker Desktop and your Wazuh containers first.' }
$manager = $dockerNames | Where-Object { $_ -match 'wazuh[._-]?manager' } | Select-Object -First 1
if (-not $manager) { throw 'No running Wazuh manager container found. Start your Wazuh Docker stack first.' }

function Test-ReadyUrl {
    param([string]$Url)
    try { Invoke-RestMethod -Uri $Url -TimeoutSec 2 | Out-Null; return $true }
    catch { return $false }
}
foreach ($url in @('http://localhost:3000/health', 'http://localhost:4000/api/health', 'http://localhost:5173')) {
    if (Test-ReadyUrl $url) { throw "A service is already answering at $url. Close the old server windows before starting this pipeline." }
}

$agentConfig = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\ossec.conf'
if (Test-Path -LiteralPath $agentConfig) {
    $agentText = [System.IO.File]::ReadAllText($agentConfig)
    if ($agentText -notmatch 'idsprobe-\*\.log') {
        throw 'The Windows Wazuh agent is not configured for timestamped demo files. Run Install-Live-Wazuh-Monitor.ps1 once from Administrator PowerShell.'
    }
}

$shell = (Get-Process -Id $PID).Path
function Start-Terminal {
    param([string]$Folder, [string]$Command)
    Start-Process -FilePath $shell -WorkingDirectory $Folder -ArgumentList @('-NoExit', '-Command', $Command) | Out-Null
}
function Wait-ForUrl {
    param([string]$Url, [string]$Label)
    for ($i = 0; $i -lt 45; $i++) {
        try { Invoke-RestMethod -Uri $Url -TimeoutSec 2 | Out-Null; return }
        catch { Start-Sleep -Seconds 1 }
    }
    throw "$Label did not become ready at $Url. Check its terminal window."
}

Write-Host "Using Wazuh manager container: $manager"
Write-Host 'Opening Member 3, Member 4 and dashboard in separate PowerShell windows...'
Start-Terminal $Analytics 'npm start'
Start-Terminal $Backend 'npm start'
Start-Terminal $Dashboard 'npm run dev -- --host 127.0.0.1'

Wait-ForUrl 'http://localhost:3000/health' 'Member 3 analytics API'
Wait-ForUrl 'http://localhost:4000/api/health' 'Member 4 backend API'
Wait-ForUrl 'http://localhost:5173' 'Member 5 dashboard'

Write-Host 'Starting the live bridge...'
Start-Terminal $Root 'node .\integration\scripts\liveBridge.js'
Start-Sleep -Seconds 2
Start-Process 'http://localhost:5173'
Write-Host ''
Write-Host 'Live pipeline started.' -ForegroundColor Green
Write-Host 'Sign in with admin@ids.lab / LabDemo#2026.'
Write-Host 'Generate a harmless sample event with .\live-wazuh-automation\Run-Simulated-PortScan.ps1'
Write-Host 'Keep all four terminal windows open. Stop them with Ctrl+C.'

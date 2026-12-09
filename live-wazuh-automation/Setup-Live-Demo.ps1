$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$nodeText = (node -p "process.versions.node").Trim()
$nodeVersion = [version]$nodeText
$nodeSupported = (($nodeVersion.Major -eq 20) -and ($nodeVersion -ge [version]'20.19.0')) -or (($nodeVersion.Major -ge 22) -and (($nodeVersion.Major -gt 22) -or ($nodeVersion -ge [version]'22.12.0')))
if (-not $nodeSupported) { throw "Node.js $nodeText found. Use Node.js 20.19+ or 22.12+ for this project's Vite version." }

function Set-EnvValue {
    param([string]$File, [string]$Name, [string]$Value)
    $lines = @()
    if (Test-Path -LiteralPath $File) { $lines = [System.IO.File]::ReadAllLines($File) }
    $pattern = '^\s*#?\s*' + [regex]::Escape($Name) + '\s*='
    $found = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match $pattern) {
            $lines[$i] = "$Name=$Value"
            $found = $true
            break
        }
    }
    if (-not $found) { $lines += "$Name=$Value" }
    [System.IO.File]::WriteAllLines($File, $lines, [System.Text.UTF8Encoding]::new($false))
}

$Backend = Join-Path $Root 'member4-backend'
$BackendEnv = Join-Path $Backend '.env'
if (-not (Test-Path -LiteralPath $BackendEnv)) {
    Copy-Item -LiteralPath (Join-Path $Backend '.env.example') -Destination $BackendEnv
    Write-Host 'Created member4-backend/.env from .env.example.'
}
# Preserve an existing custom ingest key; the Node bridge reads it from this file.
$envText = [System.IO.File]::ReadAllText($BackendEnv)
if ($envText -notmatch '(?m)^\s*INGEST_API_KEY\s*=') {
    Set-EnvValue $BackendEnv 'INGEST_API_KEY' 'dev-ingest-key'
}
Set-EnvValue $BackendEnv 'DATA_MODE' 'mock'
Set-EnvValue $BackendEnv 'CLEAN_LIVE_DEMO' 'true'
Set-EnvValue $BackendEnv 'AUTO_BLOCK_ENABLED' 'false'
Set-EnvValue $BackendEnv 'PORT' '4000'
Set-EnvValue $BackendEnv 'CORS_ORIGINS' 'http://localhost:5173'
Set-EnvValue $BackendEnv 'APP_URL' 'http://localhost:5173'

$Dashboard = Join-Path $Root 'member5-dashboard'
$DashboardEnv = Join-Path $Dashboard '.env'
if (-not (Test-Path -LiteralPath $DashboardEnv)) {
    Copy-Item -LiteralPath (Join-Path $Dashboard '.env.example') -Destination $DashboardEnv
    Write-Host 'Created member5-dashboard/.env from .env.example.'
}
Set-EnvValue $DashboardEnv 'VITE_DATA_MODE' 'api'
Set-EnvValue $DashboardEnv 'VITE_API_URL' 'http://localhost:4000/api'

$folders = @('member3-analytics-evaluation', 'member4-backend', 'member5-dashboard')
foreach ($folder in $folders) {
    $working = Join-Path $Root $folder
    Write-Host "Installing dependencies in $folder ..."
    Push-Location -LiteralPath $working
    try {
        npm install
        if ($LASTEXITCODE -ne 0) { throw "npm install failed in $folder (exit $LASTEXITCODE)." }
    } finally { Pop-Location }
}

Write-Host ''
Write-Host 'Setup complete.' -ForegroundColor Green
Write-Host 'Backend starts clean; automatic blocking is disabled.'
Write-Host 'Next: run .\live-wazuh-automation\Start-Live-Pipeline.ps1'

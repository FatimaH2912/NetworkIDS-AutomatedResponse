$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Node = Get-Command node -ErrorAction SilentlyContinue
if (-not $Node) { throw 'Node.js is not installed or is not on PATH.' }

Push-Location -LiteralPath $Root
try {
    Write-Host 'Starting live Wazuh -> Member 3 -> Member 4 bridge. Press Ctrl+C to stop.'
    node .\integration\scripts\liveBridge.js
    if ($LASTEXITCODE -ne 0) { throw "Live bridge exited with code $LASTEXITCODE." }
} finally { Pop-Location }

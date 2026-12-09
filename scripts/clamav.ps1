$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$composeFile = Join-Path $projectRoot 'infra\compose.yaml'

New-Item -ItemType Directory -Force -Path (Join-Path $projectRoot 'data\clamav') | Out-Null
docker compose -f $composeFile up -d clamav
docker compose -f $composeFile ps clamav

Write-Host 'ClamAV 正在启动并更新病毒库。首次运行可能需要数分钟。' -ForegroundColor Cyan

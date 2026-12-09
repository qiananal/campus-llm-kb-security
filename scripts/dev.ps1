$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'

if (-not (Test-Path -LiteralPath $python)) {
    throw '未找到 .venv，请先执行环境初始化。'
}

Push-Location $projectRoot
try {
    & $python -m uvicorn app.main:app --app-dir apps/api --reload --port 8000
} finally {
    Pop-Location
}

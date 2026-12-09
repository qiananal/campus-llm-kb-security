$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$python = Join-Path $projectRoot '.venv-llm-guard\Scripts\python.exe'
$modelRoot = Join-Path $projectRoot 'models\huggingface'

if (-not (Test-Path -LiteralPath $python)) {
    throw '未找到 .venv-llm-guard，请先安装 LLM Guard 独立环境。'
}

New-Item -ItemType Directory -Force -Path $modelRoot | Out-Null
$env:HF_HOME = $modelRoot
$env:HF_HUB_CACHE = Join-Path $modelRoot 'hub'
$env:HF_HUB_OFFLINE = '1'
$env:TRANSFORMERS_OFFLINE = '1'

Push-Location $projectRoot
try {
    & $python -m uvicorn app:app --app-dir services/llm_guard_service --port 8001
} finally {
    Pop-Location
}

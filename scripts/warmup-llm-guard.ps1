$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$python = Join-Path $projectRoot '.venv-llm-guard\Scripts\python.exe'
$modelRoot = Join-Path $projectRoot 'models\huggingface'

New-Item -ItemType Directory -Force -Path $modelRoot | Out-Null
$env:HF_HOME = $modelRoot
$env:HF_HUB_CACHE = Join-Path $modelRoot 'hub'
$env:HF_HUB_OFFLINE = '1'
$env:TRANSFORMERS_OFFLINE = '1'

Push-Location (Join-Path $projectRoot 'services\llm_guard_service')
try {
    & $python warmup.py
} finally {
    Pop-Location
}

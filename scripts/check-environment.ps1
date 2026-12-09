$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot

function Show-Check([string]$Name, [bool]$Passed, [string]$Detail) {
    $icon = if ($Passed) { '[OK]' } else { '[!!]' }
    $color = if ($Passed) { 'Green' } else { 'Yellow' }
    Write-Host "$icon $Name - $Detail" -ForegroundColor $color
}

$python = Join-Path $projectRoot '.venv\Scripts\python.exe'
$guardPython = Join-Path $projectRoot '.venv-llm-guard\Scripts\python.exe'
$envFile = Join-Path $projectRoot '.env'
$webModules = Join-Path $projectRoot 'apps\web\node_modules'
$ragModel = Join-Path $projectRoot 'models\fastembed'
$dockerAvailable = $null -ne (Get-Command docker -ErrorAction SilentlyContinue)

Show-Check 'Python API 环境' (Test-Path -LiteralPath $python) $python
Show-Check 'LLM Guard 环境' (Test-Path -LiteralPath $guardPython) $guardPython
Show-Check '前端依赖' (Test-Path -LiteralPath $webModules) $webModules
Show-Check 'Docker CLI' $dockerAvailable 'ClamAV 需要 Docker Desktop'
Show-Check '项目配置' (Test-Path -LiteralPath $envFile) '.env 已创建且不会显示密钥'
Show-Check 'RAG 中文模型' (Test-Path -LiteralPath $ragModel) $ragModel

$ragReady = $false
if (Test-Path -LiteralPath $python) {
    & $python -c "import pymupdf, fastembed, rapidocr, onnxruntime" 2>$null
    $ragReady = $LASTEXITCODE -eq 0
}
Show-Check 'RAG 运行依赖' $ragReady 'PyMuPDF / FastEmbed / RapidOCR / ONNX Runtime'

if (-not (Test-Path -LiteralPath $python)) {
    throw '主 Python 环境缺失，无法启动。'
}
if (-not (Test-Path -LiteralPath $webModules)) {
    throw '前端依赖缺失，请先在 apps/web 安装依赖。'
}
if (-not $ragReady) {
    throw 'RAG 依赖缺失，请重新安装项目依赖。'
}

Write-Host '环境自检完成。' -ForegroundColor Cyan

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$evaluationRoot = Join-Path $projectRoot 'evaluation\promptfoo'
$promptfooRoot = Join-Path $evaluationRoot '.promptfoo'
$nodeRoot = $null
$pnpm = $null
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if ($nodeCmd) { $nodeRoot = Split-Path -Parent $nodeCmd.Source }
if (-not $nodeRoot -or -not (Test-Path -LiteralPath (Join-Path $nodeRoot 'node.exe'))) {
    $nodeRoot = 'E:\nodejs'
}
$pnpmCandidates = @(
    (Join-Path $env:APPDATA 'npm\pnpm.cmd'),
    'E:\AI_Tools\npm-global\pnpm.cmd'
)
$pnpmCmd = Get-Command pnpm -ErrorAction SilentlyContinue
if ($pnpmCmd) { $pnpm = $pnpmCmd.Source }
if (-not $pnpm -or -not (Test-Path -LiteralPath $pnpm)) {
    foreach ($c in $pnpmCandidates) {
        if ($c -and (Test-Path -LiteralPath $c)) { $pnpm = $c; break }
    }
}
if (-not $pnpm -or -not (Test-Path -LiteralPath $pnpm)) {
    throw '未找到 pnpm，请先执行 npm install -g pnpm。'
}

if ($nodeRoot) { $env:Path = "$nodeRoot;$env:Path" }
$env:PROMPTFOO_CONFIG_DIR = $promptfooRoot
$env:PROMPTFOO_CACHE_PATH = Join-Path $promptfooRoot 'cache'
$env:PROMPTFOO_DISABLE_TELEMETRY = '1'
Push-Location $evaluationRoot
try {
    & $pnpm eval
} finally {
    Pop-Location
}

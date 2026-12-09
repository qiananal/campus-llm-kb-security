param(
    [ValidateSet('dev', 'build', 'preview')]
    [string]$Command = 'dev'
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$webRoot = Join-Path $projectRoot 'apps\web'

# 解析 Node.js：优先 PATH 中的 node，其次系统安装目录，最后 WorkBuddy 托管版本
$node = $null
$cmd = Get-Command node -ErrorAction SilentlyContinue
if ($cmd) { $node = $cmd.Source }
if (-not $node -or -not (Test-Path -LiteralPath $node)) {
    $candidates = @(
        'E:\nodejs\node.exe',
        (Join-Path $env:USERPROFILE '.workbuddy\binaries\node\versions\22.22.2-3\node.exe')
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) { $node = $c; break }
    }
}
if (-not $node -or -not (Test-Path -LiteralPath $node)) {
    throw '未找到可用的 Node.js，请安装 Node.js 或将 node 加入 PATH。'
}

$vite = Join-Path $webRoot 'node_modules\vite\bin\vite.js'
if (-not (Test-Path -LiteralPath $vite)) {
    throw "前端依赖缺失，请先在 apps/web 目录执行 npm install。"
}

Push-Location $webRoot
try {
    if ($Command -eq 'dev') {
        & $node $vite --host 127.0.0.1 --port 5173 --strictPort
    } elseif ($Command -eq 'build') {
        & $node $vite build
    } else {
        & $node $vite preview --host 127.0.0.1 --port 4173 --strictPort
    }
    exit $LASTEXITCODE
} finally {
    Pop-Location
}

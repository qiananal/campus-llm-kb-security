$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$processFile = Join-Path $projectRoot 'data\runtime\processes.json'

if (Test-Path -LiteralPath $processFile) {
    $entries = @(Get-Content -Raw -LiteralPath $processFile | ConvertFrom-Json)
    foreach ($entry in $entries) {
        $process = Get-Process -Id $entry.id -ErrorAction SilentlyContinue
        if ($process -and $process.StartTime.ToString('O') -eq $entry.started) {
            Stop-Process -Id $entry.id -Force
            Write-Host "已停止 $($entry.name) (PID $($entry.id))"
        }
    }
    Remove-Item -LiteralPath $processFile -Force
}

if (Get-Command docker -ErrorAction SilentlyContinue) {
    docker compose -f (Join-Path $projectRoot 'infra\compose.yaml') stop clamav
}
Write-Host '平台服务已停止。' -ForegroundColor Cyan

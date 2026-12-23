# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

$ErrorActionPreference = 'Stop'
$dir = $PSScriptRoot
$gameLog = Join-Path $dir 'game-runtime.log'
$gameError = Join-Path $dir 'game-runtime.err.log'
$bootLog = Join-Path $dir 'bootkit-game.log'

Remove-Item $gameLog, $gameError, $bootLog -Force -ErrorAction SilentlyContinue
$game = Start-Process -FilePath (Join-Path $dir 'game.exe') `
    -RedirectStandardOutput $gameLog `
    -RedirectStandardError $gameError `
    -PassThru

try {
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $gameLog) {
            $text = Get-Content $gameLog -Raw -ErrorAction SilentlyContinue
            if ($text -match 'HP=100 AMMO=30 SCORE=0 game start') {
                break
            }
        }
        Start-Sleep -Milliseconds 100
    }
    & (Join-Path $dir 'bootkit-game.exe') --auto *> $bootLog
    $exitCode = $LASTEXITCODE
    Start-Sleep -Milliseconds 3500
} finally {
    if ($game -and -not $game.HasExited) {
        Stop-Process -Id $game.Id -Force -ErrorAction SilentlyContinue
    }
}

Add-Content -Path $bootLog -Value ('EXIT=' + $exitCode)
Get-Content -Path $bootLog
Write-Output ''
Get-Content -Path $gameLog
exit $exitCode

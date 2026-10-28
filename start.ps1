# start.ps1 - PowerShell counterpart of ./start.sh. Keep behaviour in sync with the .sh.
#
# FORGE daemon launcher (Windows).
#
# Usage:
#   .\start.ps1                      run in the foreground (Ctrl-C to stop)
#   .\start.ps1 -addr :9000          extra arguments are passed through to forge
#
# The script does one thing: run forge and decide from the exit code whether to
# relaunch it.
#
#   0      clean stop by the user    -> leave the loop
#   other  abnormal exit            -> relaunch after a backoff (1 -> 2 -> 4 ... capped at 60s)
#
# Ctrl-C reaches forge directly. Windows delivers CTRL_C_EVENT to every process in
# the console group, so there is no SIGTERM to trap and forward: forge shuts down
# itself, and the loop is not re-entered because this script is stopped with it.

Set-Location -LiteralPath $PSScriptRoot

$bin = Join-Path $PSScriptRoot 'forge.exe'
if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
    [Console]::Error.WriteLine('[forge] executable not found: .\forge.exe')
    exit 1
}

$maxDelay = 60
$delay = 1

while ($true) {
    & $bin @args
    $code = $LASTEXITCODE

    if ($code -eq 0) {
        Write-Output '[forge] exited normally'
        exit 0
    }

    [Console]::Error.WriteLine("[forge] abnormal exit (code=$code), restarting in ${delay}s")
    Start-Sleep -Seconds $delay
    $delay *= 2
    if ($delay -gt $maxDelay) { $delay = $maxDelay }
}

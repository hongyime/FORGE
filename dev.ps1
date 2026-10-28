# dev.ps1 - PowerShell counterpart of ./dev.sh. Keep behaviour in sync with the .sh.
#
# Development mode: backend (127.0.0.1:8787) and traffic proxy (:8788) run together
# with the frontend next dev server (:5173). Frontend /api is reverse-proxied to the
# backend. Ctrl-C stops both.
#
# The single-binary layout (frontend embedded) is described in the README; it does not
# use this script.

Set-Location -LiteralPath $PSScriptRoot

# Backend: plain `go run`, frontend not embedded.
$psi = [System.Diagnostics.ProcessStartInfo]::new('go')
foreach ($a in @('run', './cmd/forge', '-addr', '127.0.0.1:8787', '-proxy', '127.0.0.1:8788')) {
    $psi.ArgumentList.Add($a)
}
$psi.WorkingDirectory = $PSScriptRoot
$psi.UseShellExecute = $false
$backend = [System.Diagnostics.Process]::Start($psi)

# Frontend hot reload. npm is a .cmd shim, so it goes through cmd.exe.
$psi = [System.Diagnostics.ProcessStartInfo]::new('cmd.exe')
foreach ($a in @('/c', 'npm', 'run', 'dev')) { $psi.ArgumentList.Add($a) }
$psi.WorkingDirectory = Join-Path $PSScriptRoot 'web'
$psi.UseShellExecute = $false
$frontend = [System.Diagnostics.Process]::Start($psi)

Write-Output '[dev] backend :8787 / proxy :8788 / ui http://localhost:5173  (Ctrl-C to stop)'

try {
    while (-not $backend.HasExited -or -not $frontend.HasExited) {
        Start-Sleep -Milliseconds 250
    }
} finally {
    # /T kills the tree: `go run` and npm both spawn a child process that would
    # otherwise outlive this script.
    foreach ($p in @($backend, $frontend)) {
        if (-not $p.HasExited) { & taskkill.exe /T /F /PID $p.Id 2>&1 | Out-Null }
    }
}

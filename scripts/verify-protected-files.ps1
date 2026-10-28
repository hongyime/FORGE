# verify-protected-files.ps1 - PowerShell counterpart of ./verify-protected-files.sh. Keep behaviour in sync with the .sh.
#
# Fail when an agent-behaviour file changed without the owner updating the
# protected manifest in a separate commit. There is deliberately no override.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
$manifest = 'policy/protected-files.sha256'
$fail = 0

if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) {
    [Console]::Error.WriteLine("protected: manifest is missing: $manifest")
    exit 1
}

$manifestPaths = @()
foreach ($line in Get-Content -LiteralPath $manifest) {
    $entry = $line.Trim()
    if ($entry -eq '' -or $entry.StartsWith('#')) { continue }
    $parts = $entry -split '\s+', 2
    $expected = $parts[0]
    $path = if ($parts.Count -gt 1) { $parts[1] } else { '' }

    if ($expected -eq 'ABSENT') {
        if ($path -ne '' -and (Test-Path -LiteralPath $path)) {
            [Console]::Error.WriteLine("protected: $path must not exist (manifest says ABSENT)")
            $fail = 1
        }
        continue
    }

    $manifestPaths += $path
    if ($path -eq '' -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        [Console]::Error.WriteLine("protected: $path is missing (manifest has a hash)")
        $fail = 1
        continue
    }
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        [Console]::Error.WriteLine("protected: $path changed (expected $expected, got $actual)")
        $fail = 1
    }
}

if (Test-Path -LiteralPath '.agents' -PathType Container) {
    foreach ($f in Get-ChildItem -LiteralPath '.agents' -Filter '*.md' -File -Recurse -Force -ErrorAction SilentlyContinue) {
        $rel = [System.IO.Path]::GetRelativePath($root, $f.FullName).Replace('\', '/')
        if ($manifestPaths -notcontains $rel) {
            [Console]::Error.WriteLine("protected: new agent file $rel is not in the manifest")
            $fail = 1
        }
    }
}

if ($fail -ne 0) {
    [Console]::Error.WriteLine('policy check failed: agent-behaviour files are protected. Owner must update policy/protected-files.sha256 in a reviewed commit.')
}
exit $fail

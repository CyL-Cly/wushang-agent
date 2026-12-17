#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'WushangAgent'
$exe = Join-Path $root 'wushang-agent.exe'
$next = Join-Path $root 'wushang-agent.next.exe'
$previous = Join-Path $root 'wushang-agent.previous.exe'
$name = 'WushangAgent'
if ((Get-Service $name).Status -ne 'Running') { return }
if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected installation directory' }
$lock = [IO.File]::Open((Join-Path $root 'update.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
try {
    Remove-Item -LiteralPath $next -ErrorAction SilentlyContinue
    $result = @(& $exe stage-update)
    if ($LASTEXITCODE -eq 0) { return }
    if ($LASTEXITCODE -ne 10) { throw 'Update check failed' }
    $version = & $next version
    if ($LASTEXITCODE -or $version -ne $result[-1]) { throw 'Invalid new version' }
    & $next token-files (Join-Path $root 'config.toml') | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot read agent configuration' }
    if ((Get-Service $name).Status -ne 'Running') { return }
    Stop-Service $name
    try {
        [IO.File]::Replace($next, $exe, $previous)
    } catch {
        Start-Service $name
        throw
    }
    try {
        Start-Service $name
        Start-Sleep -Seconds 6
        if ((Get-Service $name).Status -ne 'Running') { throw 'New service failed' }
    } catch {
        Stop-Service $name -ErrorAction SilentlyContinue
        [IO.File]::Replace($previous, $exe, $next)
        Start-Service $name
        throw
    }
} finally {
    Remove-Item -LiteralPath $next -ErrorAction SilentlyContinue
    $lock.Dispose()
}

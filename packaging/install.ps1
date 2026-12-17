#Requires -RunAsAdministrator
param([switch]$Uninstall, [switch]$Upgrade)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'WushangAgent'
$exe = Join-Path $root 'wushang-agent.exe'
$cfg = Join-Path $root 'config.toml'
$name = 'WushangAgent'
$task = 'WushangAgentUpdate'
if ($Upgrade) {
    & "$PSScriptRoot\wushang-agent.exe" token-files $cfg | Out-Null
    if ($LASTEXITCODE) { throw 'Invalid existing configuration' }
    & "$PSScriptRoot\install.ps1" -Uninstall
}
if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
        Disable-ScheduledTask -TaskName $task | Out-Null
        Stop-ScheduledTask -TaskName $task
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
    Stop-Service $name
    sc.exe delete $name
    if ($LASTEXITCODE) { throw 'Cannot remove service' }
    Remove-Item -LiteralPath $exe
    Remove-Item -LiteralPath (Join-Path $root 'update.ps1'),(Join-Path $root 'wushang-agent.previous.exe') -ErrorAction SilentlyContinue
    Write-Host "Kept configuration and credential in $root. Revoke the device in Dashboard."
    return
}
if (Get-Service $name -ErrorAction SilentlyContinue) { throw 'Uninstall the previous service first' }
if (!(Test-Path $root)) { New-Item -ItemType Directory -Path $root | Out-Null }
if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected installation directory' }
icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE) { throw 'Cannot restrict access' }
Copy-Item -LiteralPath "$PSScriptRoot\wushang-agent.exe" -Destination $exe
$import = !(Test-Path -LiteralPath $cfg)
$source = if ($import) { Join-Path $PSScriptRoot 'config.toml' } else { $cfg }
$tokens = @(& $exe token-files $source)
if ($LASTEXITCODE -or !$tokens.Count) { throw 'Cannot read server configuration' }
if ($import) {
    foreach ($token in $tokens) {
        $path = Join-Path $PSScriptRoot $token
        if (Test-Path -LiteralPath (Join-Path $root $token)) { throw 'Credential conflict in installation directory' }
        if (!(Test-Path -LiteralPath $path -PathType Leaf) -and $tokens.Count -gt 1) { throw 'Pair all servers first' }
    }
    foreach ($token in $tokens) {
        $path = Join-Path $PSScriptRoot $token
        if (Test-Path -LiteralPath $path -PathType Leaf) { Copy-Item -LiteralPath $path -Destination $root }
    }
    Copy-Item -LiteralPath $source -Destination $cfg
}
if ($tokens.Count -eq 1 -and !(Test-Path -LiteralPath (Join-Path $root $tokens[0]))) {
    $code = Read-Host 'Pairing code' -AsSecureString
    # A PowerShell profile may add a BOM or UTF-16 NULs to native stdin.
    $OutputEncoding = [Text.Encoding]::ASCII
    [Net.NetworkCredential]::new('', $code).Password | & $exe pair $cfg
    if ($LASTEXITCODE) { throw 'Pairing failed' }
}
New-Service -Name $name -BinaryPathName ('"{0}" service "{1}"' -f $exe,$cfg) -StartupType Automatic
Start-Service $name
Copy-Item -LiteralPath "$PSScriptRoot\update.ps1" -Destination $root -Force
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}\update.ps1"' -f $root)
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10) -RepetitionInterval (New-TimeSpan -Hours 6)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 6) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null

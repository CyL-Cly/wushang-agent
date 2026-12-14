#Requires -RunAsAdministrator
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'WushangAgent'
$exe = Join-Path $root 'wushang-agent.exe'
$cfg = Join-Path $root 'config.toml'
$name = 'WushangAgent'
if ($Uninstall) {
    Stop-Service $name
    sc.exe delete $name
    if ($LASTEXITCODE) { throw 'Cannot remove service' }
    Remove-Item -LiteralPath $exe
    Write-Host "Kept configuration and credential in $root. Revoke the device in Dashboard."
    return
}
if (Get-Service $name -ErrorAction SilentlyContinue) { throw 'Uninstall the previous service first' }
if (!(Test-Path $root)) { New-Item -ItemType Directory -Path $root | Out-Null }
if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected installation directory' }
icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE) { throw 'Cannot restrict access' }
if (!(Test-Path $cfg)) { Copy-Item -LiteralPath "$PSScriptRoot\config.toml" -Destination $cfg }
Copy-Item -LiteralPath "$PSScriptRoot\wushang-agent.exe" -Destination $exe
if (!(Test-Path "$root\device.token")) {
    $code = Read-Host 'Pairing code' -AsSecureString
    [Net.NetworkCredential]::new('', $code).Password | & $exe pair $cfg
    if ($LASTEXITCODE) { throw 'Pairing failed' }
}
New-Service -Name $name -BinaryPathName ('"{0}" service "{1}"' -f $exe,$cfg) -StartupType Automatic
Start-Service $name

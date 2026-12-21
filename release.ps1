[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Version,
    [ValidateSet('linux','windows','openwrt','linux-amd64','windows-amd64','openwrt-25.12-arm64','all')]
    [string]$Platform,
    [switch]$Yes,
    [switch]$DryRun,
    [switch]$NoWait,
    [switch]$LocalWindows,
    [switch]$AllowDirty,
    [switch]$AllowBranch,
    [string]$Notes,
    [string]$NotesFile,
    [string]$Verify,
    [string]$Watch,
    [int]$Timeout = 0,
    [int]$Poll = 0,
    [switch]$Help,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'packaging\release.py'
if (-not (Test-Path -LiteralPath $scriptPath)) {
    throw "Missing script: $scriptPath"
}

$pyCmd = Get-Command python -ErrorAction SilentlyContinue
$pyPrefix = @()
if ($pyCmd) {
    $pyExe = $pyCmd.Source
} else {
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if (-not $pyLauncher) {
        throw 'Python 3 not found in PATH.'
    }
    $pyExe = $pyLauncher.Source
    $pyPrefix = @('-3')
}

$pyArgs = @()
$pyArgs += $pyPrefix
$pyArgs += $scriptPath

if ($Help) {
    $pyArgs += '--help'
} else {
    if ($Version) { $pyArgs += $Version }
    if ($Platform) { $pyArgs += @('--platform', $Platform.ToLowerInvariant()) }
    if ($Yes) { $pyArgs += '--yes' }
    if ($DryRun) { $pyArgs += '--dry-run' }
    if ($NoWait) { $pyArgs += '--no-wait' }
    if ($LocalWindows) { $pyArgs += '--local-windows' }
    if ($AllowDirty) { $pyArgs += '--allow-dirty' }
    if ($AllowBranch) { $pyArgs += '--allow-branch' }
    if ($Notes) { $pyArgs += @('--notes', $Notes) }
    if ($NotesFile) { $pyArgs += @('--notes-file', $NotesFile) }
    if ($Verify) { $pyArgs += @('--verify', $Verify) }
    if ($Watch) { $pyArgs += @('--watch', $Watch) }
    if ($Timeout -gt 0) { $pyArgs += @('--timeout', "$Timeout") }
    if ($Poll -gt 0) { $pyArgs += @('--poll', "$Poll") }
    if ($ExtraArgs) { $pyArgs += $ExtraArgs }
}

$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
& $pyExe @pyArgs
exit $LASTEXITCODE

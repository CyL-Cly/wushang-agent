<#
.SYNOPSIS
    在一台干净的 Windows 机器上自动准备 Wushang Agent 的编译环境，克隆仓库并完成构建。

.DESCRIPTION
    通过 Git 克隆 CNB 源码，并补齐 MSVC x64、Windows SDK、CMake 和 Ninja。
    按 vcpkg.json 的 builtin-baseline 初始化独立的 vcpkg Git 仓库。
    调用项目的 build.cmd 完成 Release 构建、测试与打包。可在失败后重复执行。
    -GitHubMirror 仅用于固定提交、可验证签名或具有预期摘要的下载。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\setup-build-env.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\setup-build-env.ps1 `
        -RepoUrl https://cnb.cool/runner_action/wushang-agent -WorkDir C:\wushang-build
#>
[CmdletBinding()]
param(
    [string]$RepoUrl = 'https://cnb.cool/runner_action/wushang-agent',
    [string]$WorkDir = 'C:\ws-build',
    [string]$VcpkgRoot = (Join-Path $WorkDir 'vcpkg'),
    [string]$GitHubMirror = 'https://gh-proxy.com',
    [ValidateSet('17', '18')]
    [string]$VsChannel = '17',
    [switch]$SkipInstall,
    [switch]$SkipBuild,
    [switch]$NoMirror
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$WorkDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkDir)
$VcpkgRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($VcpkgRoot)
if ($NoMirror) { $GitHubMirror = '' }
$GitHubMirror = $GitHubMirror.TrimEnd('/')
if ($GitHubMirror -and $GitHubMirror -notmatch '^https://[a-zA-Z0-9.:-]+(/[\w./-]+)?$') {
    throw 'GitHubMirror 必须是 HTTPS 镜像地址'
}
$env:GIT_TERMINAL_PROMPT = '0'
$env:VCPKG_DISABLE_METRICS = '1'
$RepoDir    = Join-Path $WorkDir 'wushang-agent'
$LogFile    = Join-Path $WorkDir 'setup-build-env.log'
$StatusFile = Join-Path $WorkDir 'status.txt'
$BuildLog   = Join-Path $WorkDir 'build.log'
$CurlExe    = Join-Path $env:SystemRoot 'System32\curl.exe'
$VsWhere    = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$GitHubHosts = 'github.com', 'codeload.github.com', 'objects.githubusercontent.com', 'raw.githubusercontent.com'

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

function Log([string]$Message) {
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message
    Write-Host $line
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
}

function Set-Status([string]$Value) {
    Set-Content -LiteralPath $StatusFile -Value $Value -Encoding UTF8
}

# 合并原生命令的 stdout/stderr，实时记录耗时的下载和编译步骤。
function Invoke-Logged {
    param([string]$Program, [string[]]$Arguments, [string]$Directory = $WorkDir)
    Push-Location -LiteralPath $Directory
    try {
        $ErrorActionPreference = 'Continue'
        & $Program @Arguments 2>&1 | ForEach-Object {
            $line = $_.ToString()
            Write-Host $line
            Add-Content -LiteralPath $BuildLog -Value $line -Encoding UTF8 -ErrorAction Stop
        }
        return $LASTEXITCODE
    } finally { Pop-Location }
}

function Test-GitHubUrl([string]$Url) {
    foreach ($host_ in $GitHubHosts) {
        if ($Url -like "https://$host_/*") { return $true }
    }
    return $false
}

# 依次尝试镜像与直连；返回是否成功。
function Invoke-Download {
    param([string]$Url, [string]$OutFile, [int]$TimeoutSec = 900, [switch]$AllowMirror, [string]$Sha256)
    if ($Sha256 -and (Test-Path -LiteralPath $OutFile) -and (Get-FileHash -LiteralPath $OutFile).Hash -eq $Sha256) {
        return $true
    }
    $candidates = @()
    if ($AllowMirror -and $GitHubMirror -and (Test-GitHubUrl $Url)) {
        $candidates += "$GitHubMirror/$Url"
    }
    foreach ($candidate in ($candidates + $Url)) {
        Log "下载 $candidate"
        $options = @('-fsSL', '--proto', '=https', '--retry', '2', '--connect-timeout', '20', '--max-time', "$TimeoutSec")
        # 只有已知 SHA256 时才允许 Windows 吊销列表暂时不可达。
        if ($Sha256) { $options += '--ssl-revoke-best-effort' }
        $code = Invoke-Logged $CurlExe ($options + @('-o', $OutFile, $candidate))
        if (!$code -and (Test-Path -LiteralPath $OutFile) -and (Get-Item -LiteralPath $OutFile).Length) {
            if (!$Sha256 -or (Get-FileHash -LiteralPath $OutFile).Hash -eq $Sha256) { return $true }
            Log "SHA256 校验失败 $candidate"
        }
        Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
    }
    return $false
}

function Assert-MicrosoftSignature([string]$Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '^CN=Microsoft Corporation,') {
        throw "Microsoft 签名验证失败 $Path"
    }
}

function Install-Git {
    if (Get-Command git -ErrorAction SilentlyContinue) { Log 'Git 已安装'; return }
    Log '安装 Git for Windows'
    $installer = Join-Path $WorkDir 'Git-installer.exe'
    # GitHub Releases API 可能限流，安装包与官方发布的 SHA256 配对更新。
    $url = 'https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.2/Git-2.56.1.2-64-bit.exe'
    $sha = '4666c08263a3d9e2b2631cc27a4b4b4fac67ce9815470b8fe10219dc09bd8b1f'
    if (!(Invoke-Download -Url $url -OutFile $installer -Sha256 $sha -AllowMirror)) { throw 'Git 安装包下载失败' }
    $p = Start-Process -FilePath $installer -WindowStyle Hidden -ArgumentList '/VERYSILENT', '/NORESTART', '/NOCANCEL', '/SP-' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Git 安装失败，退出码 $($p.ExitCode)" }
    $env:PATH = "$env:ProgramFiles\Git\cmd;$env:PATH"
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'Git 安装后仍不可用' }
}

function Get-VsInstallPath {
    if (-not (Test-Path -LiteralPath $VsWhere)) { return $null }
    $path = & $VsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($path) { return $path.Trim() }
    return $null
}

function Test-WindowsSdk {
    $kits = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction SilentlyContinue
    return ($kits.KitsRoot10 -and (Test-Path "$($kits.KitsRoot10)\Lib\*\um\x64\kernel32.lib"))
}

function Install-BuildTools {
    $existing = Get-VsInstallPath
    if ($existing -and (Test-WindowsSdk)) { Log "MSVC 和 SDK 已安装：$existing"; return }
    $bootstrapper = Join-Path $WorkDir 'vs_BuildTools.exe'
    $url = "https://aka.ms/vs/$VsChannel/release/vs_BuildTools.exe"
    if (-not (Invoke-Download -Url $url -OutFile $bootstrapper -TimeoutSec 600)) { throw 'Build Tools 引导程序下载失败' }
    Assert-MicrosoftSignature $bootstrapper
    Log '安装 Visual Studio Build Tools（MSVC x64 + Windows SDK + CMake/Ninja），通常需要 20-60 分钟'
    $p = Start-Process -FilePath $bootstrapper -WindowStyle Hidden -ArgumentList @(
        '--quiet', '--wait', '--norestart', '--nocache',
        '--add', 'Microsoft.VisualStudio.Workload.VCTools',
        '--add', 'Microsoft.VisualStudio.Component.VC.CMake.Project',
        '--includeRecommended') -Wait -PassThru
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "Build Tools 安装失败，退出码 $($p.ExitCode)" }
    if (-not (Get-VsInstallPath)) { throw 'Build Tools 安装完成但未找到 MSVC 工具集' }
    if (-not (Test-WindowsSdk)) { throw 'Build Tools 安装完成但未找到 Windows SDK' }
}

# 优先使用现有工具。缺少时由同一 vcpkg 基线下载、校验并解压对应的便携版。
function Resolve-Tool {
    param([string]$Name, [string]$VsRelative)
    $command = Get-Command "$Name.exe" -ErrorAction SilentlyContinue
    if ($command -and ($Name -ne 'cmake' -or $command.Version -ge [version]'3.24')) { return $command.Source }
    $vs = Get-VsInstallPath
    if ($vs) {
        $candidate = Join-Path $vs $VsRelative
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    if ($SkipInstall) { throw "未找到 $Name，请移除 -SkipInstall 后重试" }
    Log "通过 vcpkg 下载 $Name"
    $exe = Join-Path $VcpkgRoot 'vcpkg.exe'
    $ErrorActionPreference = 'Continue'
    $path = & $exe fetch $Name --x-stderr-status 2>&1 | ForEach-Object {
        if ($_ -is [string]) { $_ } else { Log $_.ToString() }
    } | Select-Object -Last 1
    if ($LASTEXITCODE -or !$path -or !(Test-Path -LiteralPath $path)) { throw "$Name 下载失败" }
    return $path
}

# vcpkg 的 x-script 资产源：镜像优先、直连兜底，下载后自行校验 SHA512。
function Write-MirrorFetcher {
    param([string]$Path)
    $mirror = $GitHubMirror
    $script = @'
param([string]$Url, [string]$Sha512, [string]$Dst)
$ErrorActionPreference = 'Continue'
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Dst)) | Out-Null
$curl = '__CURL__'
$candidates = @()
if ('__MIRROR__' -and $Url -match '^https://(codeload\.|objects\.|raw\.)?github(usercontent)?\.com/') {
    $candidates += '__MIRROR__/' + $Url
}
$candidates += $Url
foreach ($candidate in $candidates) {
    & $curl -sS -L --fail --proto =https --retry 2 --connect-timeout 20 --speed-limit 1024 --speed-time 90 -o $Dst $candidate
    if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $Dst)) {
        $hash = (Get-FileHash -LiteralPath $Dst -Algorithm SHA512).Hash.ToLower()
        if ($hash -eq $Sha512.ToLower()) { exit 0 }
        Write-Host "SHA512 mismatch: $candidate"
        Remove-Item -LiteralPath $Dst -Force -ErrorAction SilentlyContinue
    }
}
exit 1
'@
    Set-Content -LiteralPath $Path -Value ($script.Replace('__MIRROR__', $mirror).Replace('__CURL__', ($CurlExe -replace '\\', '/'))) -Encoding UTF8
}

function Sync-Repo {
    if (Test-Path -LiteralPath (Join-Path $RepoDir '.git')) {
        $origin = git -C $RepoDir remote get-url origin
        if ($LASTEXITCODE -or ($origin -replace '\.git/?$|/$') -cne ($RepoUrl -replace '\.git/?$|/$')) {
            throw "已有仓库来源不匹配，请指定其他 -WorkDir"
        }
        if ((git -C $RepoDir status --porcelain) -or $LASTEXITCODE) {
            throw "工作目录含未提交修改，请检查 $RepoDir"
        }
        Log "更新已有仓库 $RepoDir"
        if ((Invoke-Logged git @('-C', $RepoDir, 'pull', '--ff-only'))) { throw 'git pull 失败' }
    } else {
        Log "克隆 $RepoUrl"
        if ((Invoke-Logged git @('clone', '--', $RepoUrl, $RepoDir))) { throw 'git clone 失败' }
    }
    Log "源码提交 $(git -C $RepoDir rev-parse HEAD)"
}

function Install-Vcpkg {
    $manifest = Get-Content -LiteralPath (Join-Path $RepoDir 'vcpkg.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $rev = $manifest.'builtin-baseline'
    if ($rev -notmatch '^[0-9a-f]{40}$') { throw 'vcpkg.json 缺少有效的 builtin-baseline' }
    if (!(Test-Path -LiteralPath (Join-Path $VcpkgRoot '.git'))) {
        if ((Test-Path -LiteralPath $VcpkgRoot) -and (Get-ChildItem -LiteralPath $VcpkgRoot -Force)) {
            throw "已有目录不是 vcpkg Git 仓库，请另选 -VcpkgRoot（$VcpkgRoot）"
        }
        if ((Invoke-Logged git @('init', '-q', $VcpkgRoot))) { throw '初始化 vcpkg 失败' }
    }
    $head = git -C $VcpkgRoot rev-parse --verify --quiet HEAD
    if ($head -and $head -ne $rev) { throw "已有 vcpkg 版本不同，请为 $rev 指定新的 -VcpkgRoot" }
    if (!$head) {
        Log "获取 vcpkg 基线 $rev"
        $url = 'https://github.com/microsoft/vcpkg.git'
        $fetch = @('-C', $VcpkgRoot, '-c', 'http.lowSpeedLimit=1024', '-c', 'http.lowSpeedTime=60', 'fetch', '--depth=1')
        $code = Invoke-Logged git ($fetch + @($url, $rev))
        if ($code -and $GitHubMirror) { $code = Invoke-Logged git ($fetch + @("$GitHubMirror/$url", $rev)) }
        if ($code -or (Invoke-Logged git @('-C', $VcpkgRoot, 'checkout', '-q', '--detach', $rev))) {
            throw "无法检出 vcpkg 基线 $rev"
        }
    }
    $metadata = Get-Content -LiteralPath (Join-Path $VcpkgRoot 'scripts\vcpkg-tool-metadata.txt') -Raw
    if ($metadata -notmatch '(?m)^VCPKG_TOOL_RELEASE_TAG=(\d{4}-\d\d-\d\d)\s*$') { throw '无法读取 vcpkg 工具版本' }
    $tag = $Matches[1]
    $exe = Join-Path $VcpkgRoot 'vcpkg.exe'
    if (!(Test-Path -LiteralPath $exe)) {
        $url = "https://github.com/microsoft/vcpkg-tool/releases/download/$tag/vcpkg.exe"
        $temp = Join-Path $WorkDir 'vcpkg-bootstrap.exe'
        if (!(Invoke-Download -Url $url -OutFile $temp -AllowMirror)) { throw 'vcpkg 下载失败' }
        Assert-MicrosoftSignature $temp
        Move-Item -LiteralPath $temp -Destination $exe
    }
    Assert-MicrosoftSignature $exe
    $version = & $exe version
    if ($LASTEXITCODE -or "$version" -notlike "*$tag*") { throw "需要 vcpkg $tag，请检查 $exe" }
    Log "vcpkg $tag 就绪"
}

# 项目使用 CMake 3.24 的 FetchContent 子构建。预填下载缓存，CMake 会再次验证 URL_HASH。
function Save-ProjectDependencies {
    $source = Get-Content -LiteralPath (Join-Path $RepoDir 'CMakeLists.txt') -Raw
    $pattern = 'FetchContent_Declare\(\s*(\w+)\s+URL\s+(https://\S+)\s+URL_HASH\s+SHA256=([a-fA-F0-9]{64})'
    foreach ($m in [regex]::Matches($source, $pattern)) {
        $name = $m.Groups[1].Value.ToLowerInvariant()
        $url = $m.Groups[2].Value
        $sha = $m.Groups[3].Value
        $dir = Join-Path $RepoDir "build\_deps\$name-subbuild\$name-populate-prefix\src"
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $file = [IO.Path]::GetFileName(([uri]$url).AbsolutePath)
        if ($file -notmatch '\.(zip|tar|tar\.gz|tgz|tar\.xz|tar\.bz2)$') { $file = 'archive.tar' }
        if (!(Invoke-Download -Url $url -OutFile (Join-Path $dir $file) -Sha256 $sha -AllowMirror)) {
            Log "预下载 $name 失败，将由 CMake 直接下载"
        }
    }
}

function Set-BuildEnvironment {
    $env:VCPKG_ROOT = $VcpkgRoot
    if (!$env:VCPKG_MAX_CONCURRENCY) { $env:VCPKG_MAX_CONCURRENCY = '6' }
    if ($GitHubMirror) {
        $fetcher = Join-Path $WorkDir 'gh-mirror-fetch.ps1'
        Write-MirrorFetcher -Path $fetcher
        $psExe = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -replace '\\', '/'
        $fetcherPath = $fetcher -replace '\\', '/'
        $env:X_VCPKG_ASSET_SOURCES = "clear;x-script,`"$psExe`" -NoProfile -ExecutionPolicy Bypass -File `"$fetcherPath`" {url} {sha512} {dst}"
    }
    $cmake = Resolve-Tool 'cmake' 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
    $ninja = Resolve-Tool 'ninja' 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe'
    $env:PATH = "$(Split-Path $cmake);$(Split-Path $ninja);$env:PATH"
    Log "cmake: $cmake"
    Log "ninja: $ninja"
    Log "VCPKG_ROOT: $VcpkgRoot"
}

Set-Status 'RUNNING'
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin -and -not $SkipInstall) { throw '安装编译环境需要管理员权限，请以管理员身份运行' }

    Log "工作目录 $WorkDir"
    Log "仓库 $RepoUrl"
    Log "GitHub 镜像 $(if ($GitHubMirror) { $GitHubMirror } else { '已禁用' })"

    if (-not $SkipInstall) {
        Log '[1/6] Git'
        Install-Git
    } else {
        Log '跳过工具安装（-SkipInstall）'
    }
    Log '[2/6] 克隆仓库'
    Sync-Repo
    if (-not $SkipInstall) {
        Log '[3/6] Visual Studio Build Tools'
        Install-BuildTools
        Log '[4/6] vcpkg'
        Install-Vcpkg
    }
    if (!(Test-Path -LiteralPath (Join-Path $VcpkgRoot 'vcpkg.exe'))) { throw '缺少 vcpkg.exe' }
    Log '[5/6] CMake / Ninja'
    Set-BuildEnvironment

    if ($SkipBuild) {
        Log '[6/6] 跳过构建（-SkipBuild）'
        Set-Status 'SUCCESS'
        exit 0
    }

    Log '[6/6] 构建'
    Save-ProjectDependencies
    if ((Invoke-Logged cmd.exe @('/d', '/c', 'build.cmd') $RepoDir)) { throw "构建失败，详见 $BuildLog" }
    $zip = Join-Path $RepoDir 'dist\wushang-agent-windows-amd64.zip'
    $exe = Join-Path $RepoDir 'dist\windows-amd64\wushang-agent.exe'
    $sum = Get-Content -LiteralPath (Join-Path $RepoDir 'dist\windows-amd64\SHA256SUMS')
    if ($sum -ne "$((Get-FileHash -LiteralPath $exe).Hash)  wushang-agent.exe") { throw '程序 SHA256 校验失败' }
    Log "产物 $zip SHA256=$((Get-FileHash -LiteralPath $zip).Hash)"
    Log '完成'
    Set-Status 'SUCCESS'
    exit 0
} catch {
    Log "失败：$($_.Exception.Message)"
    Set-Status "FAILED $($_.Exception.Message)"
    exit 1
}

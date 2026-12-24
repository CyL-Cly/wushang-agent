param(
    [Parameter(Mandatory)][ValidatePattern('^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$')][string]$Version,
    [ValidateSet('windows-amd64', 'linux-amd64', 'openwrt-25.12-arm64')][string[]]$Platforms = @('windows-amd64', 'linux-amd64', 'openwrt-25.12-arm64'),
    [string]$KeyPath,
    [string]$OpenSSL = 'openssl'
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot
$dir = (Resolve-Path "$repo\dist\v$Version").Path
$key = if ($KeyPath) { (Resolve-Path $KeyPath).Path } else { "$repo\.signature\update-ed25519.pem" }
$work = (New-Item -Type Directory -Path "$repo\build\sign-$([guid]::NewGuid())").FullName
$ascii = [Text.Encoding]::ASCII
try {
    & $OpenSSL pkey -in $key -pubout -out "$work\public.pem"
    if ($LASTEXITCODE) { throw 'Cannot load release key' }
    $public = (Get-Content "$work\public.pem")[1]
    if (!(Select-String -LiteralPath "$repo\src\app\update.cpp" -SimpleMatch $public -Quiet)) { throw 'Signing key mismatch' }
    $versions = Get-Content -LiteralPath "$repo\packaging\versions.json" -Raw | ConvertFrom-Json
    $checksums = foreach ($platform in $Platforms) {
        if ($versions.$platform -ne $Version) { throw "Wrong version for $platform" }
        $stem = "$dir\wushang-agent-$platform"
        $windows = $platform -eq 'windows-amd64'
        $archive = if ($windows) { "$stem.zip" } else { "$stem.tar.gz" }
        $entry = if ($windows) { 'wushang-agent.exe' } else { './wushang-agent' }
        tar.exe -xf $archive -C $work $entry
        if ($LASTEXITCODE) { throw "Cannot extract $platform" }
        if ($windows -and (& "$work\$entry" version) -ne $Version) { throw 'Wrong package version' }
        Copy-Item -LiteralPath "$work\$entry" -Destination "$stem.bin" -Force
        $size = (Get-Item "$stem.bin").Length
        if ($size -le 0 -or $size -gt 64MB) { throw 'Invalid executable size' }
        $hash = (Get-FileHash "$stem.bin").Hash.ToLowerInvariant()
        $metadata = $ascii.GetBytes("wushang-v1 $platform $Version $size $hash" + [char]10)
        [IO.File]::WriteAllBytes("$work\metadata", $metadata)
        & $OpenSSL pkeyutl -sign -rawin -inkey $key -in "$work\metadata" -out "$work\sig"
        if ($LASTEXITCODE) { throw "Signing failed for $platform" }
        & $OpenSSL pkeyutl -verify -rawin -pubin -inkey "$work\public.pem" -in "$work\metadata" -sigfile "$work\sig" | Out-Null
        if ($LASTEXITCODE) { throw "Signature verification failed for $platform" }
        $signature = [IO.File]::ReadAllBytes("$work\sig")
        if ($signature.Length -ne 64) { throw 'Unexpected signature size' }
        [IO.File]::WriteAllBytes("$stem.manifest", ($signature + $metadata))

        # Signed manifest for the install archive itself: first-install bootstraps
        # must authenticate the package before unpacking it, and the .bin
        # manifest above only covers the extracted executable.
        $archiveSize = (Get-Item -LiteralPath $archive).Length
        $archiveHash = (Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant()
        $archiveMetadata = $ascii.GetBytes("wushang-archive-v1 $platform $Version $archiveSize $archiveHash" + [char]10)
        [IO.File]::WriteAllBytes("$work\archive-metadata", $archiveMetadata)
        & $OpenSSL pkeyutl -sign -rawin -inkey $key -in "$work\archive-metadata" -out "$work\archive-sig"
        if ($LASTEXITCODE) { throw "Archive signing failed for $platform" }
        & $OpenSSL pkeyutl -verify -rawin -pubin -inkey "$work\public.pem" -in "$work\archive-metadata" -sigfile "$work\archive-sig" | Out-Null
        if ($LASTEXITCODE) { throw "Archive signature verification failed for $platform" }
        $archiveSignature = [IO.File]::ReadAllBytes("$work\archive-sig")
        if ($archiveSignature.Length -ne 64) { throw 'Unexpected archive signature size' }
        [IO.File]::WriteAllBytes("$stem.archive.manifest", ($archiveSignature + $archiveMetadata))

        foreach ($file in $archive, "$stem.bin", "$stem.manifest", "$stem.archive.manifest") {
            (Get-FileHash $file).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($file)
        }
    }
    [IO.File]::WriteAllText("$dir\SHA256SUMS", ($checksums -join [char]10) + [char]10, $ascii)
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

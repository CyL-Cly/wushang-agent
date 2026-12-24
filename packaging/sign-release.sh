#!/usr/bin/env bash
# 为发布包生成自动更新所需的 .bin / .manifest 与 SHA256SUMS（Linux 版）。
#
# 与 packaging/sign-release.ps1 逻辑完全一致：
#   * 私钥公钥必须与 src/app/update.cpp 内嵌公钥一致
#   * 版本号必须与 packaging/versions.json 的目标平台版本 一致
#   * metadata = "wushang-v1 <platform> <version> <size> <sha256>\n"
#   * manifest = 64 字节 Ed25519 签名 + metadata（覆盖 .bin，自动更新使用）
#   * archive metadata = "wushang-archive-v1 <platform> <version> <size> <sha256>\n"
#   * <stem>.archive.manifest = 64 字节签名 + archive metadata（覆盖安装包，
#     首次安装脚本在解包前校验）
#
# 用法：
#   sh packaging/sign-release.sh --version 2.1.6 --platforms linux-amd64,openwrt-25.12-arm64
#
# 私钥来源（按优先级）：
#   1. --key <pem 路径>
#   2. 环境变量 RELEASE_ED25519_KEY（.signature/update-ed25519.pem 的 base64）
set -euo pipefail

version=""
platforms=""
key_path="${RELEASE_ED25519_KEY_FILE:-}"
openssl_bin="${OPENSSL:-openssl}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
dir=""

while [ $# -gt 0 ]; do
  case "$1" in
    --version) version="$2"; shift 2 ;;
    --platforms) platforms="$2"; shift 2 ;;
    --key) key_path="$2"; shift 2 ;;
    --openssl) openssl_bin="$2"; shift 2 ;;
    --dir) dir="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

[ -n "$version" ] || { echo "--version is required" >&2; exit 2; }
[ -n "$platforms" ] || { echo "--platforms is required" >&2; exit 2; }
printf '%s' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' \
  || { echo "unexpected version: $version" >&2; exit 2; }

[ -n "$dir" ] || dir="$repo/dist/v$version"
[ -d "$dir" ] || { echo "missing package directory: $dir" >&2; exit 1; }

work="$(mktemp -d)"
key_cleanup=""
cleanup() {
  rm -rf "$work"
  if [ -n "$key_cleanup" ]; then rm -f "$key_cleanup"; fi
  return 0
}
trap cleanup EXIT

if [ -z "$key_path" ]; then
  [ -n "${RELEASE_ED25519_KEY:-}" ] || { echo "no signing key: pass --key or set RELEASE_ED25519_KEY" >&2; exit 1; }
  key_cleanup="$work/update-ed25519.pem"
  printf '%s' "$RELEASE_ED25519_KEY" | tr -d '\r\n' | base64 -d > "$key_cleanup"
  chmod 600 "$key_cleanup"
  key_path="$key_cleanup"
fi

"$openssl_bin" pkey -in "$key_path" -pubout -out "$work/public.pem"
public="$(sed -n '2p' "$work/public.pem")"
grep -Fq "$public" "$repo/src/app/update.cpp" || { echo "signing key mismatch" >&2; exit 1; }


checksums=""
IFS=',' read -r -a list <<< "$platforms"
for platform in "${list[@]}"; do
  case "$platform" in
    linux-amd64|openwrt-25.12-arm64) archive_ext="tar.gz"; entry="./wushang-agent" ;;
    windows-amd64) archive_ext="zip"; entry="wushang-agent.exe" ;;
    *) echo "unsupported platform: $platform" >&2; exit 2 ;;
  esac
  [ "$(python3 "$repo/packaging/platform_versions.py" "$platform")" = "$version" ] || {
    echo "wrong version for $platform" >&2; exit 1
  }
  stem="$dir/wushang-agent-$platform"
  archive="$stem.$archive_ext"
  [ -f "$archive" ] || { echo "missing package: $archive" >&2; exit 1; }

  rm -f "$work/$entry"
  if [ "$archive_ext" = zip ]; then
    unzip -o -q "$archive" "$entry" -d "$work"
  else
    tar -xf "$archive" -C "$work" "$entry"
  fi
  [ -f "$work/$entry" ] || { echo "cannot extract $platform" >&2; exit 1; }

  cp -f "$work/$entry" "$stem.bin"
  size="$(stat -c %s "$stem.bin")"
  if [ "$size" -le 0 ] || [ "$size" -gt 67108864 ]; then echo "invalid executable size" >&2; exit 1; fi
  hash="$(sha256sum "$stem.bin" | cut -d' ' -f1)"

  printf 'wushang-v1 %s %s %s %s\n' "$platform" "$version" "$size" "$hash" > "$work/metadata"
  "$openssl_bin" pkeyutl -sign -rawin -inkey "$key_path" -in "$work/metadata" -out "$work/sig"
  "$openssl_bin" pkeyutl -verify -rawin -pubin -inkey "$work/public.pem" -in "$work/metadata" -sigfile "$work/sig" > /dev/null
  [ "$(stat -c %s "$work/sig")" -eq 64 ] || { echo "unexpected signature size" >&2; exit 1; }

  cat "$work/sig" "$work/metadata" > "$stem.manifest"

  # Signed manifest for the install archive itself. First-install bootstraps must
  # authenticate the package before unpacking it, and the .bin manifest above
  # only covers the extracted executable.
  archive_size="$(stat -c %s "$archive")"
  archive_hash="$(sha256sum "$archive" | cut -d' ' -f1)"
  printf 'wushang-archive-v1 %s %s %s %s\n' "$platform" "$version" "$archive_size" "$archive_hash" > "$work/archive-metadata"
  "$openssl_bin" pkeyutl -sign -rawin -inkey "$key_path" -in "$work/archive-metadata" -out "$work/archive-sig"
  "$openssl_bin" pkeyutl -verify -rawin -pubin -inkey "$work/public.pem" -in "$work/archive-metadata" \
    -sigfile "$work/archive-sig" > /dev/null
  [ "$(stat -c %s "$work/archive-sig")" -eq 64 ] || { echo "unexpected archive signature size" >&2; exit 1; }
  cat "$work/archive-sig" "$work/archive-metadata" > "$stem.archive.manifest"

  for file in "$archive" "$stem.bin" "$stem.manifest" "$stem.archive.manifest"; do
    checksums="${checksums}$(sha256sum "$file" | cut -d' ' -f1)  $(basename "$file")\n"
  done
  echo "signed $platform ($size bytes, $hash; archive $archive_size bytes, $archive_hash)"
done

# 只写本次签名覆盖到的文件；与其它流水线合并由 packaging/cnb-release.py 负责。
printf '%b' "$checksums" | sed '/^$/d' > "$dir/SHA256SUMS"
echo "wrote $dir/SHA256SUMS"

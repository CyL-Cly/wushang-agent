#!/bin/sh
# Standalone bootstrap for the Linux panel. The release owns service setup.
set -eu

fail() {
  echo "$1" >&2
  exit 1
}

github=https://github.com/CyL-Cly/wushang-agent/releases
region=${WUSHANG_UPDATE_REGION:-auto}
if [ "$region" = auto ]; then
  zone=${TZ:-$(cat /etc/timezone 2>/dev/null || readlink /etc/localtime 2>/dev/null || true)}
  case "$zone" in
    *Asia/Shanghai|*Asia/Chongqing|*Asia/Harbin|*Asia/Urumqi|*PRC|CST-8) region=cn ;;
  esac
fi
primary=$github
fallback=https://gh-proxy.com/$github
if [ "$region" = cn ]; then
  primary=$fallback
  fallback=$github
fi
platform=linux-amd64
archive=wushang-agent-$platform.tar.gz
manifest=wushang-agent-$platform.archive.manifest

# Release signing key (Ed25519). Must stay identical to src/app/update.cpp.
release_pubkey='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAq5BQEbUjGyZ+h2XFjAE969nTQhdW7aWZ/HoE9CnTZJg=
-----END PUBLIC KEY-----'

fetch_url() {
  curl -q -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --retry 2 \
    --connect-timeout 15 --max-time 600 "$1" -o "$2"
}

fetch_release() {
  fetch_url "$primary/$1/$2" "$2" || fetch_url "$fallback/$1/$2" "$2"
}

# Authenticate the archive with the pinned release key *before* anything is
# unpacked or executed. The manifest is 64 raw signature bytes followed by
# "wushang-archive-v1 <platform> <version> <size> <sha256>".
verify_release() {
  manifest_bytes=$(wc -c < "$manifest" | tr -d ' ')
  [ "$manifest_bytes" -gt 64 ] && [ "$manifest_bytes" -le 512 ] || fail '发布签名清单无效。'
  dd if="$manifest" of=manifest.sig bs=1 count=64 2>/dev/null
  dd if="$manifest" of=manifest.meta bs=1 skip=64 2>/dev/null
  printf '%s\n' "$release_pubkey" > release-pub.pem
  openssl pkeyutl -verify -rawin -pubin -inkey release-pub.pem -in manifest.meta -sigfile manifest.sig >/dev/null 2>&1 ||
    fail '发布签名校验失败，拒绝安装（需要支持 Ed25519 的 OpenSSL 3.0+）。'
  set -- $(cat manifest.meta)
  [ "$#" -eq 5 ] || fail '发布签名清单格式错误。'
  [ "$1" = wushang-archive-v1 ] || fail '发布签名清单类型不符。'
  [ "$2" = "$platform" ] || fail '发布签名清单属于其它平台。'
  case "$3" in ''|*[!0-9.]*) fail '发布版本号格式错误。' ;; esac
  case "$4" in ''|*[!0-9]*) fail '安装包大小格式错误。' ;; esac
  case "$5" in ''|*[!0-9a-f]*) fail '安装包校验值格式错误。' ;; esac
  [ "${#5}" -eq 64 ] || fail '安装包校验值格式错误。'
  fetch_release "download/linux-v$3" "$archive"
  [ "$4" = "$(wc -c < "$archive" | tr -d ' ')" ] || fail '安装包大小与签名清单不一致。'
  [ "$5" = "$(sha256sum "$archive" | cut -d' ' -f1)" ] || fail '安装包校验值与签名清单不一致。'
}

# Reject archives that could write outside the extraction directory, carry links
# or exceed the unpacked size budget, before a single byte is extracted.
check_listing() {
  while IFS= read -r entry; do
    case "$entry" in
      /*|*..*) fail "安装包包含不安全路径：$entry" ;;
      ./*) entry=${entry#./} ;;
    esac
    case "$entry" in
      ''|*/) ;;
      */*) fail "安装包包含嵌套路径：$entry" ;;
      *) ;;
    esac
  done < "$1"
  awk '
    { type = substr($1, 1, 1); total += $3 + 0;
      if (type != "-" && type != "d") { printf "不安全的条目类型：%s\n", $0; exit 1 } }
    END { if (total > 536870912) { printf "安装包解压后过大：%d 字节\n", total; exit 1 } }
  ' "$2" || fail '安装包结构不安全。'
}

inspect_archive() {
  tar -tzf "$archive" > archive.list 2>/dev/null || fail '无法读取安装包目录。'
  [ -s archive.list ] || fail '安装包为空。'
  tar -tzvf "$archive" > archive.verbose 2>/dev/null || fail '无法检查安装包结构。'
  check_listing archive.list archive.verbose
}

main() {
  [ "$#" -eq 0 ] || fail '用法：sh install-panel.sh（仅用于首次安装）'
  [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || fail '仅支持 Linux x86_64。'
  [ "$(id -u)" = 0 ] || fail '请以 root 身份运行。'
  [ -d /run/systemd/system ] || fail '需要使用 systemd 的 Linux 主机。'
  for tool in curl openssl tar sha256sum awk mktemp systemctl; do
    command -v "$tool" >/dev/null || fail "缺少依赖：$tool"
  done
  if [ -e /usr/local/bin/wushang-agent ] || [ -e /etc/systemd/system/wushang-agent.service ]; then
    fail '已安装 Wushang Agent。请在面板内检查更新，或在新版完整包目录执行 sh install.sh upgrade。'
  fi

  umask 077
  work=$(mktemp -d /tmp/wushang-panel.XXXXXXXX)
  trap 'cd / && rm -rf "$work"' EXIT
  trap 'exit 1' HUP INT TERM
  cd "$work"
  echo '正在下载无伤 Linux 服务器管理面板最新正式版…'
  fetch_release latest/download "$manifest"
  verify_release
  inspect_archive

  mkdir package
  tar -xzf "$archive" --no-same-owner -C package
  cd package
  [ -f wushang-panel.service ] && [ ! -f wushang-agent.init ] || fail '安装包不支持 Linux 面板。'
  sh ./install.sh --panel
}

main "$@"

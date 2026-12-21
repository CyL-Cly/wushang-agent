#!/bin/sh
# Standalone bootstrap for the Linux panel. The release owns service setup.
set -eu

fail() {
  echo "$1" >&2
  exit 1
}

download() {
  curl -q -fsSL --proto '=https' --retry 2 --connect-timeout 15 --max-time 300 \
    "$base/$1" -o "$1"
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
  base=https://cnb.cool/runner_action/wushang-agent/-/releases/latest/download
  archive=wushang-agent-linux-amd64.tar.gz
  echo '正在下载无伤 Linux 服务器管理面板最新正式版…'
  download SHA256SUMS
  download "$archive"
  # Check only this archive, never arbitrary paths from the multi-platform list.
  digest=$(awk -v name="$archive" '$2 == name { print $1 }' SHA256SUMS)
  case "$digest" in *[!0-9a-fA-F]*) fail '发布清单中的 SHA-256 格式错误。' ;; esac
  [ "${#digest}" -eq 64 ] || fail '发布清单中缺少有效的 Linux 安装包校验值。'
  printf '%s  %s\n' "$digest" "$archive" | sha256sum -c - || fail '安装包校验失败，请稍后重试。'

  mkdir package
  tar -xzf "$archive" --no-same-owner -C package
  cd package
  [ -f wushang-panel.service ] && [ ! -f wushang-agent.init ] || fail '安装包不支持 Linux 面板。'
  sh ./install.sh --panel
}

main "$@"

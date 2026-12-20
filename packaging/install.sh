#!/bin/sh
set -eu
case "${1:-}" in
  -h|--help)
    cat <<'EOF'
Usage: install.sh [panel|--panel|--no-panel|monitor|upgrade|uninstall]

Linux options:
  (no args)   Prompt whether to enable the server panel (interactive),
              or honor WUSHANG_PANEL=0|1 (default: 1 in non-interactive mode).
  panel       Enable and install the server panel service (--panel).
  monitor     Install monitoring-only agent without the server panel (--no-panel).
  upgrade     Upgrade the existing service while keeping its current mode.
  uninstall   Stop and remove the service and binary (keeps /etc/wushang).

Environment:
  WUSHANG_PANEL=0|1   Disable or enable the server panel during install.
EOF
    exit 0 ;;
esac
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || exit 1
umask 077
if [ -f wushang-agent.init ]; then
  [ -f /etc/openwrt_release ] || exit 1
  bin=/usr/bin/wushang-agent
  init=/etc/init.d/wushang-agent
else
  [ -d /run/systemd/system ] || exit 1
  bin=/usr/local/bin/wushang-agent
  init=/etc/systemd/system/wushang-agent.service
fi
if [ "${1:-}" = uninstall ]; then
  if [ -x /etc/init.d/wushang-update ]; then
    /etc/init.d/wushang-update stop
    /etc/init.d/wushang-update disable
    rm -f /etc/init.d/wushang-update
  elif [ -f /etc/systemd/system/wushang-update.timer ]; then
    systemctl disable --now wushang-update.timer
    systemctl stop wushang-update.service
    rm -f /etc/systemd/system/wushang-update.timer /etc/systemd/system/wushang-update.service
  fi
  if [ -f wushang-agent.init ]; then "$init" stop; "$init" disable; else systemctl disable --now wushang-agent.service; fi
  rm -f "$init" "$bin" "$bin.previous" /etc/wushang/update.sh
  if [ -f wushang-agent.service ]; then systemctl daemon-reload; fi
  echo 'Configuration and device credential kept under /etc/wushang. Revoke the device in Dashboard.'
  exit
fi
sha256sum -c SHA256SUMS
mode=monitor
mode_set=0
if [ ! -f wushang-agent.init ]; then
  case "${1:-}" in
    '') ;;
    panel|--panel|--enable-panel|--panel=1|--panel=yes|--panel=true|--panel=on)
      mode=panel
      mode_set=1 ;;
    monitor|--no-panel|--disable-panel|--panel=0|--panel=no|--panel=false|--panel=off)
      mode=monitor
      mode_set=1 ;;
    upgrade)
      mode_set=1
      if [ -f "$init" ] && grep -qx 'ExecStart=/usr/local/bin/wushang-agent' "$init"; then
        mode=panel
      fi ;;
    *)
      echo 'Usage: install.sh [panel|--panel|--no-panel|monitor|upgrade|uninstall]' >&2
      exit 2 ;;
  esac
  if [ "$mode_set" = 0 ]; then
    panel_opt="${WUSHANG_PANEL-${ENABLE_PANEL-}}"
    if [ -n "$panel_opt" ]; then
      case "$panel_opt" in
        1|y|Y|yes|YES|true|TRUE|on|ON) mode=panel ;;
        0|n|N|no|NO|false|FALSE|off|OFF) mode=monitor ;;
        *)
          echo "Invalid WUSHANG_PANEL value: $panel_opt (expected 0 or 1)" >&2
          exit 2 ;;
      esac
    elif [ -t 0 ]; then
      printf '是否启用服务器管理面板？[Y/n]: '
      read -r ans || ans=''
      case "$ans" in
        ''|y|Y|yes|YES|Yes|1) mode=panel ;;
        n|N|no|NO|No|0) mode=monitor ;;
        *)
          echo "无效选项：$ans（请输入 y 或 n）" >&2
          exit 2 ;;
      esac
    else
      mode=panel
    fi
  fi
fi
if [ "$mode" = panel ]; then
  # Validate the executable and host before making any changes.
  [ "$(uname -m)" = x86_64 ] || { echo 'Linux AMD64 required' >&2; exit 1; }
  ./wushang-agent version >/dev/null
  for tool in curl openssl tar systemctl; do
    command -v "$tool" >/dev/null || { echo "Missing dependency: $tool" >&2; exit 1; }
  done
  if [ "${1:-}" = upgrade ]; then
    # The same offline replacement path is used by signed automatic updates.
    exec sh ./update.sh panel-upgrade "$PWD/wushang-agent"
  fi
  [ ! -e "$bin" ] && [ ! -e "$init" ] || { echo 'Use install.sh upgrade for an existing service'; exit 1; }
  [ ! -L /etc/wushang ] || exit 1
  install -d -m 700 /etc/wushang /var/lib/wushang
  if [ ! -f /etc/wushang/config.toml ]; then
    printf 'auto_update = false\nservers = []\n' > /etc/wushang/config.toml
  fi
  install -m 755 wushang-agent "$bin"
  install -m 700 update.sh /etc/wushang/update.sh
  install -m 644 wushang-panel.service "$init"
  install -m 644 wushang-update.service wushang-update.timer /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now wushang-agent.service
  ready=0
  for attempt in $(seq 1 20); do
    sleep 1
    if systemctl is-active --quiet wushang-agent.service && "$bin" health; then ready=1; break; fi
  done
  if [ "$ready" != 1 ]; then
    echo 'Panel health check failed. Inspect journalctl -u wushang-agent and check the configured panel port.' >&2
    systemctl disable --now wushang-agent.service
    exit 1
  fi
  systemctl enable --now wushang-update.timer
  "$bin" info
  initial=/var/lib/wushang/panel/data/initial-password.txt
  if [ -s "$initial" ]; then cat "$initial"; fi
  exit 0
fi
if [ "${1:-}" = upgrade ]; then
  [ -f "$bin" ] && [ -f "$init" ] && [ -f /etc/wushang/config.toml ] || exit 1
  ./wushang-agent token-files /etc/wushang/config.toml >/dev/null
  sh install.sh uninstall
fi
[ ! -e "$bin" ] && [ ! -e "$init" ] || { echo 'Use install.sh upgrade for an existing service'; exit 1; }
[ ! -L /etc/wushang ] || exit 1
mkdir -p /etc/wushang
chown root:root /etc/wushang
chmod 700 /etc/wushang
cfg=/etc/wushang/config.toml
if [ ! -f "$cfg" ]; then
  [ -f config.toml ] || { echo 'Edit a copy of config.example.toml named config.toml first'; exit 1; }
  tokens=$(./wushang-agent token-files config.toml)
  set -- $tokens
  for token do
    [ ! -e "/etc/wushang/$token" ] || { echo 'Credential conflict in installation directory'; exit 1; }
    [ "$#" = 1 ] || [ -s "$token" ] || { echo 'Pair all servers first'; exit 1; }
  done
  for token do
    if [ -s "$token" ]; then cp "$token" "/etc/wushang/$token"; fi
  done
  cp config.toml "$cfg"
else
  tokens=$(./wushang-agent token-files "$cfg")
  set -- $tokens
fi
if [ "$#" = 1 ] && [ ! -s "/etc/wushang/$1" ]; then
  echo 'Pairing code:'
  trap 'stty echo' EXIT
  stty -echo
  ./wushang-agent pair "$cfg"
  stty echo
  trap - EXIT
fi
cp wushang-agent "$bin"
chmod 755 "$bin"
cp update.sh /etc/wushang/update.sh
chmod 700 /etc/wushang/update.sh
if [ -f wushang-agent.init ]; then
  cp wushang-agent.init "$init"; chmod 755 "$init"; "$init" enable; "$init" start
  cp wushang-update.init /etc/init.d/wushang-update
  chmod 755 /etc/init.d/wushang-update
  /etc/init.d/wushang-update enable
  /etc/init.d/wushang-update start
else
  cp wushang-update.service wushang-update.timer /etc/systemd/system/
  cp wushang-agent.service "$init"; chmod 644 "$init"; systemctl daemon-reload; systemctl enable --now wushang-agent.service
  systemctl enable --now wushang-update.timer
fi

#!/bin/sh
set -eu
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
  if [ -f wushang-agent.init ]; then "$init" stop; "$init" disable; else systemctl disable --now wushang-agent.service; fi
  rm -f "$init" "$bin"
  if [ -f wushang-agent.service ]; then systemctl daemon-reload; fi
  echo 'Configuration and device credential kept under /etc/wushang. Revoke the device in Dashboard.'
  exit
fi
sha256sum -c SHA256SUMS
[ ! -e "$bin" ] && [ ! -e "$init" ] || { echo 'Uninstall the previous service first'; exit 1; }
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
if [ -f wushang-agent.init ]; then
  cp wushang-agent.init "$init"; chmod 755 "$init"; "$init" enable; "$init" start
else
  cp wushang-agent.service "$init"; chmod 644 "$init"; systemctl daemon-reload; systemctl enable --now wushang-agent.service
fi

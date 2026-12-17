#!/bin/sh
set -eu
umask 077
[ "$(id -u)" = 0 ] || exit 1
if [ "${1:-}" = schedule ]; then
  sleep 600
  while :; do
    /bin/sh /etc/wushang/update.sh || echo 'Agent update failed' >&2
    sleep 21600
  done
fi
if [ -f /etc/openwrt_release ]; then
  bin=/usr/bin/wushang-agent
  active() { /etc/init.d/wushang-agent running; }
  restart() { /etc/init.d/wushang-agent restart; }
else
  bin=/usr/local/bin/wushang-agent
  active() { systemctl is-active --quiet wushang-agent.service; }
  restart() { systemctl restart wushang-agent.service; }
fi
active || exit 0
lock=/var/run/wushang-update.lock
mkdir "$lock" || exit 1
trap 'rm -f "$bin.next" "$bin.backup-tmp"; rmdir "$lock"' EXIT
rm -f "$bin.next" "$bin.backup-tmp"
rc=0
result=$("$bin" stage-update) || rc=$?
[ "$rc" = 10 ] || exit "$rc"
expected=$(echo "$result" | tail -n 1)
chmod 755 "$bin.next"
[ "$("$bin.next" version)" = "$expected" ] || exit 1
"$bin.next" token-files /etc/wushang/config.toml >/dev/null
active || exit 0
ln "$bin" "$bin.backup-tmp"
mv -f "$bin.backup-tmp" "$bin.previous"
mv -f "$bin.next" "$bin"
if restart && sleep 6 && active; then
  echo "Updated Wushang Agent to $expected"
else
  echo 'New service failed, rolling back' >&2
  mv -f "$bin.previous" "$bin"
  restart
  exit 1
fi

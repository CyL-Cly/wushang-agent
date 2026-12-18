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
panel=0
if [ -f /etc/systemd/system/wushang-agent.service ] &&
   grep -qx 'ExecStart=/usr/local/bin/wushang-agent' /etc/systemd/system/wushang-agent.service; then
  panel=1
fi
offline=0
if [ "${1:-}" = panel-upgrade ]; then
  [ "$panel" = 1 ] && [ -x "$2" ] && active || exit 1
  offline=1
fi
active || exit 0
lock=/var/run/wushang-update.lock
mkdir "$lock" || exit 1
stopped=0
snapshot=''
cleanup() {
  if [ "$stopped" = 1 ]; then
    echo 'Panel update failed, restoring previous state' >&2
    systemctl stop wushang-agent.service || return 1
    if [ -n "$snapshot" ]; then
      rm -f "$data/panel.db" "$data/panel.db-wal" "$data/panel.db-shm"
      tar -xzf "$snapshot" -C "$data"
    fi
    if [ -f "$bin.previous" ] && ! [ "$bin.previous" -ef "$bin" ]; then mv -f "$bin.previous" "$bin"; fi
    restart
  fi
  rm -f "$bin.next" "$bin.backup-tmp"
  rmdir "$lock"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
rm -f "$bin.next" "$bin.backup-tmp"
if [ "$offline" = 1 ]; then
  install -m 755 "$2" "$bin.next"
  expected=$("$2" version)
else
  rc=0
  result=$("$bin" stage-update) || rc=$?
  [ "$rc" = 10 ] || exit "$rc"
  expected=$(echo "$result" | tail -n 1)
fi
chmod 755 "$bin.next"
[ "$("$bin.next" version)" = "$expected" ] || exit 1
if [ "$panel" = 1 ]; then
  # Reject monitoring-only binaries before stopping the current listener.
  "$bin.next" --help | grep -q 'wushang-agent health'
  "$bin" health || { echo 'Existing panel is unreachable, update cancelled' >&2; exit 1; }
else
  "$bin.next" token-files /etc/wushang/config.toml >/dev/null
fi
active || exit 0
ln "$bin" "$bin.backup-tmp"
mv -f "$bin.backup-tmp" "$bin.previous"
if [ "$panel" = 1 ]; then
  data=/var/lib/wushang/panel/data
  [ -s "$data/panel.db" ] || exit 1
  stopped=1
  systemctl stop wushang-agent.service
  set -- panel.db
  for f in panel.db-wal panel.db-shm panel-cert.pem panel-key.pem; do
    if [ -f "$data/$f" ]; then set -- "$@" "$f"; fi
  done
  tar -czf "$data/upgrade.tgz.tmp" -C "$data" "$@"
  mv -f "$data/upgrade.tgz.tmp" "$data/upgrade.tgz"
  snapshot=$data/upgrade.tgz
fi
mv -f "$bin.next" "$bin"
if [ "$panel" = 1 ]; then
  restart
  for attempt in $(seq 1 20); do
    sleep 1
    if active && "$bin" health; then
      stopped=0
      echo "Updated Wushang Panel to $expected"
      exit 0
    fi
  done
  exit 1
elif restart && sleep 6 && active; then
  echo "Updated Wushang Agent to $expected"
else
  echo 'New service failed, rolling back' >&2
  mv -f "$bin.previous" "$bin"
  restart
  exit 1
fi

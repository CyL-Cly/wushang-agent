#!/usr/bin/env bash
# End-to-end smoke test for the panel HTTP surface and CLI commands.
# Usage: tests/panel_smoke.sh [path-to-wushang-agent]
set -u

BIN="${1:-./build/linux/wushang-agent}"
PORT="${PANEL_SMOKE_PORT:-18999}"
DIR="$(mktemp -d /tmp/wushang-smoke-XXXXXX)"
LOG="$DIR/panel.log"
PASS=0
FAIL=0

ok()   { printf '  [PASS] %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '  [FAIL] %s\n' "$1"; FAIL=$((FAIL+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1 (expected $3, got $2)"; fi }

cleanup() {
  [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null
  sleep 1
  rm -rf "$DIR"
}
trap cleanup EXIT

echo "== 启动 =="
"$BIN" --data-dir "$DIR" --port "$PORT" --bind 127.0.0.1 >"$LOG" 2>&1 &
PID=$!
for _ in $(seq 1 40); do
  grep -q "面板已启动" "$LOG" && break
  sleep 0.25
done
grep -q "面板已启动" "$LOG" || { cat "$LOG"; echo "面板未能启动"; exit 1; }

ENTRY="$(grep -oE '[0-9a-f]{32}' "$LOG" | head -n1)"
PASSWORD="$(sed -n 's/.*初始密码：//p' "$LOG" | head -n1)"
BASE="https://127.0.0.1:$PORT"
[ -n "$ENTRY" ] && ok "生成 128 位安全入口" || bad "安全入口缺失"
[ "${#PASSWORD}" -ge 20 ] && ok "初始密码长度 ${#PASSWORD}" || bad "初始密码过短 (${#PASSWORD})"

code() { curl -sk -m 10 -o /dev/null -w '%{http_code}' "$@"; }
body() { curl -sk -m 10 "$@"; }

echo "== 安全入口 =="
check "错误入口返回 404" "$(code "$BASE/")" "404"
HDRS="$(curl -sk -m 10 -D - -o /dev/null "$BASE/")"
if echo "$HDRS" | grep -qi 'wushang'; then bad "404 响应泄漏面板特征"; else ok "404 响应无面板特征"; fi
check "正确入口返回首页" "$(code "$BASE/$ENTRY/")" "200"
check "正确入口静态资源" "$(code "$BASE/$ENTRY/app.js")" "200"
check "错误入口下的 API" "$(code "$BASE/api/overview")" "404"
check "未登录访问 API" "$(code "$BASE/$ENTRY/api/overview")" "401"

echo "== 登录 =="
LOGIN="$(body -X POST -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d "{\"username\":\"admin\",\"password\":\"$PASSWORD\"}" "$BASE/$ENTRY/api/auth/login")"
TOKEN="$(printf '%s' "$LOGIN" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
[ -n "$TOKEN" ] && ok "登录返回令牌" || bad "登录失败: $LOGIN"
check "携带令牌访问 API" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/overview")" "200"
check "写操作缺少防跨站头" \
  "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}' \
     "$BASE/$ENTRY/api/settings")" "403"
check "错误密码登录" \
  "$(code -X POST -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
     -d '{"username":"admin","password":"wrong-password"}' "$BASE/$ENTRY/api/auth/login")" "401"

echo "== 登录限速 =="
for _ in 1 2 3 4 5 6; do
  body -X POST -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
    -d '{"username":"admin","password":"wrong-password"}' "$BASE/$ENTRY/api/auth/login" >/dev/null
done
check "连续失败后被限速" \
  "$(code -X POST -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
     -d '{"username":"admin","password":"wrong-password"}' "$BASE/$ENTRY/api/auth/login")" "429"

echo "== 审计 =="
AUDIT="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sessions/login-events")"
printf '%s' "$AUDIT" | grep -q '"ok":false' && ok "记录失败登录事件" || bad "缺少失败登录事件"

echo "== 只读账号 =="
body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"ip":"127.0.0.1"}' "$BASE/$ENTRY/api/access/unban" >/dev/null
body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"username":"viewer","password":"Viewer-Pass-123","role":"readonly"}' "$BASE/$ENTRY/api/users" >/dev/null
RLOGIN="$(body -X POST -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"username":"viewer","password":"Viewer-Pass-123"}' "$BASE/$ENTRY/api/auth/login")"
RTOKEN="$(printf '%s' "$RLOGIN" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
[ -n "$RTOKEN" ] && ok "只读账号登录" || bad "只读账号登录失败: $RLOGIN"
check "只读账号读取概览" "$(code -H "Authorization: Bearer $RTOKEN" "$BASE/$ENTRY/api/overview")" "200"
check "只读账号访问文件接口" "$(code -H "Authorization: Bearer $RTOKEN" "$BASE/$ENTRY/api/files?path=/")" "403"
check "只读账号执行写操作" \
  "$(code -X POST -H "Authorization: Bearer $RTOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
     -d '{}' "$BASE/$ENTRY/api/settings")" "403"

echo "== 会话 =="
check "列出会话" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sessions")" "200"
SESSIONS="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sessions")"
VIEWER_ID="$(printf '%s' "$SESSIONS" | tr '{' '\n' | grep '"user":"viewer"' | sed -n 's/.*"id":\([0-9]*\).*/\1/p' | head -n1)"
if [ -n "$VIEWER_ID" ]; then
  check "强制下线指定会话" \
    "$(code -X DELETE -H "Authorization: Bearer $TOKEN" -H 'X-Wushang: 1' "$BASE/$ENTRY/api/sessions/$VIEWER_ID")" "200"
  check "被撤销的令牌失效" "$(code -H "Authorization: Bearer $RTOKEN" "$BASE/$ENTRY/api/overview")" "401"
else
  bad "未找到只读账号会话: $SESSIONS"
fi
check "撤销其他会话" \
  "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'X-Wushang: 1' "$BASE/$ENTRY/api/sessions/revoke-others")" "200"

echo "== WebSocket 鉴权 =="
WS="$(curl -sk -m 10 -o /dev/null -w '%{http_code}' -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "$BASE/$ENTRY/ws/terminal")"
[ "$WS" = "401" ] && ok "未登录终端被拒绝 ($WS)" || bad "未登录终端应返回 401，实际 $WS"

echo "== 网络访问控制 =="
# Settings writes must survive the restrictions under test, so they always carry
# the forwarded client IP and the bound Host header.
set_setting() {
  body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
    -H 'X-Forwarded-For: 10.1.2.3' -H 'Host: panel.example.com' \
    -d "$1" "$BASE/$ENTRY/api/settings" >/dev/null
}
set_setting '{"panel_allowed_ips":"10.0.0.0/8","panel_trusted_proxies":"127.0.0.1"}'
check "未授权 IP 被拒绝" "$(code "$BASE/$ENTRY/")" "404"
check "可信反代转发真实 IP 后放行" "$(code -H 'X-Forwarded-For: 10.1.2.3' "$BASE/$ENTRY/")" "200"
set_setting '{"panel_allowed_ips":"","panel_trusted_proxies":""}'
check "清除 IP 限制后放行" "$(code "$BASE/$ENTRY/")" "200"
set_setting '{"panel_domain":"panel.example.com"}'
check "非绑定域名被拒绝" "$(code "$BASE/$ENTRY/")" "404"
check "绑定域名放行" "$(code -H 'Host: panel.example.com' "$BASE/$ENTRY/")" "200"
set_setting '{"panel_domain":""}'
check "清除绑定域名后放行" "$(code "$BASE/$ENTRY/")" "200"
# Simulate a lockout that only the CLI can undo.
set_setting '{"panel_allowed_ips":"10.0.0.0/8"}'
check "锁定后界面不可访问" "$(code "$BASE/$ENTRY/")" "404"

echo "== 命令行 =="
kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; PID=""
"$BIN" reset-network --data-dir "$DIR" >"$DIR/net.txt" 2>&1
grep -q "已恢复默认监听" "$DIR/net.txt" && ok "reset-network 恢复网络配置" || { bad "reset-network 失败"; cat "$DIR/net.txt"; }
"$BIN" --data-dir "$DIR" --port "$PORT" --bind 127.0.0.1 >"$DIR/panel2.log" 2>&1 &
PID=$!
sleep 2
check "恢复网络后重新可访问" "$(code "$BASE/$ENTRY/")" "200"
kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; PID=""
"$BIN" info --data-dir "$DIR" >"$DIR/info.txt" 2>&1
grep -q "安全入口" "$DIR/info.txt" && ok "info 输出安全入口" || bad "info 输出异常: $(cat "$DIR/info.txt")"
OLD_ENTRY="$ENTRY"
"$BIN" reset-entry --data-dir "$DIR" >"$DIR/entry.txt" 2>&1
NEW_ENTRY="$(grep -oE '[0-9a-f]{32}' "$DIR/entry.txt" | head -n1)"
[ -n "$NEW_ENTRY" ] && [ "$NEW_ENTRY" != "$OLD_ENTRY" ] && ok "reset-entry 生成新入口" || bad "reset-entry 未更换入口"
"$BIN" doctor --data-dir "$DIR" >"$DIR/doctor.txt" 2>&1
grep -q "诊断通过" "$DIR/doctor.txt" && ok "doctor 诊断通过" || { bad "doctor 失败"; cat "$DIR/doctor.txt"; }
"$BIN" panel --data-dir "$DIR" >"$DIR/legacy.txt" 2>&1
grep -q "已移除" "$DIR/legacy.txt" && ok "panel 子命令已移除" || bad "panel 子命令仍可用"

echo
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ]

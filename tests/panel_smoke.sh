#!/usr/bin/env bash
# End-to-end smoke test for the panel HTTP surface and CLI commands.
# Usage: tests/panel_smoke.sh [path-to-wushang-agent]
set -u

BIN="${1:-./build/linux/wushang-agent}"
PORT="${PANEL_SMOKE_PORT:-18999}"
DIR="$(mktemp -d /tmp/wushang-smoke-XXXXXX)"
RAND_DIR=""
RAND_PID=""
LOG="$DIR/panel.log"
PASS=0
FAIL=0

ok()   { printf '  [PASS] %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '  [FAIL] %s\n' "$1"; FAIL=$((FAIL+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1 (expected $3, got $2)"; fi }

cleanup() {
  [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null
  [ -n "${RAND_PID:-}" ] && kill "$RAND_PID" 2>/dev/null
  sleep 1
  rm -rf "$DIR"
  [ -n "${RAND_DIR:-}" ] && rm -rf "$RAND_DIR"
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
USERNAME="$(sed -n 's/.*用户名：//p' "$LOG" | head -n1)"
PASSWORD="$(sed -n 's/.*初始密码：//p' "$LOG" | head -n1)"
BASE="https://127.0.0.1:$PORT"
[ -n "$ENTRY" ] && ok "生成 128 位安全入口" || bad "安全入口缺失"
[ -n "$USERNAME" ] && [ "$USERNAME" != "admin" ] && ok "生成随机管理员用户名 ($USERNAME)" || bad "管理员用户名异常 ($USERNAME)"
[ "${#PASSWORD}" -ge 20 ] && ok "初始密码长度 ${#PASSWORD}" || bad "初始密码过短 (${#PASSWORD})"

code() { curl -sk -m 10 -o /dev/null -w '%{http_code}' "$@"; }
body() { curl -sk -m 10 "$@"; }

echo "== 安全入口 =="
check "错误入口返回 404" "$(code "$BASE/")" "404"
HDRS="$(curl -sk -m 10 -D - -o /dev/null "$BASE/")"
if echo "$HDRS" | grep -qi 'wushang'; then bad "404 响应泄漏面板特征"; else ok "404 响应无面板特征"; fi
check "正确入口返回首页" "$(code "$BASE/$ENTRY/")" "200"
INDEX_HTML="$(curl -sk -m 10 "$BASE/$ENTRY/")"
JS_ASSET="$(printf '%s' "$INDEX_HTML" | grep -oE 'assets/[A-Za-z0-9_.-]+\.js' | head -n1)"
CSS_ASSET="$(printf '%s' "$INDEX_HTML" | grep -oE 'assets/[A-Za-z0-9_.-]+\.css' | head -n1)"
if printf '%s' "$INDEX_HTML" | grep -q 'id="app"'; then ok "首页为 Vue 应用入口"; else bad "首页不是 Vue 应用入口"; fi
if printf '%s' "$INDEX_HTML" | grep -q 'src="\./assets/'; then ok "静态资源使用相对路径适配入口前缀"; else bad "静态资源未使用相对路径"; fi
[ -n "$JS_ASSET" ] && check "内嵌 JS 资源可访问" "$(code "$BASE/$ENTRY/$JS_ASSET")" "200" || bad "首页未引用 JS 资源"
[ -n "$CSS_ASSET" ] && check "内嵌 CSS 资源可访问" "$(code "$BASE/$ENTRY/$CSS_ASSET")" "200" || bad "首页未引用 CSS 资源"
if [ -n "$JS_ASSET" ]; then
  JS_HDRS="$(curl -sk -m 10 -H 'Accept-Encoding: gzip' -D - -o "$DIR/js.gz" "$BASE/$ENTRY/$JS_ASSET")"
  if printf '%s' "$JS_HDRS" | grep -qi '^content-encoding: gzip'; then ok "文本资源支持 gzip 压缩"; else bad "文本资源未启用 gzip"; fi
  if gzip -t "$DIR/js.gz" 2>/dev/null; then ok "gzip 响应体完整"; else bad "gzip 响应体损坏"; fi
  if printf '%s' "$JS_HDRS" | grep -qi '^cache-control: public, max-age=31536000, immutable'; then ok "哈希资源长期缓存"; else bad "哈希资源缺少长期缓存头"; fi
  JS_PLAIN_HDRS="$(curl -sk -m 10 -H 'Accept-Encoding: identity' -D - -o /dev/null "$BASE/$ENTRY/$JS_ASSET")"
  if printf '%s' "$JS_PLAIN_HDRS" | grep -qi '^content-type: application/javascript'; then ok "JS 资源类型正确"; else bad "JS 资源 Content-Type 错误"; fi
fi
HOME_HDRS="$(curl -sk -m 10 -D - -o /dev/null "$BASE/$ENTRY/")"
if printf '%s' "$HOME_HDRS" | grep -qi "^content-security-policy: default-src 'self'"; then ok "首页返回严格 CSP"; else bad "首页缺少 CSP"; fi
if printf '%s' "$HOME_HDRS" | grep -qi '^cache-control: no-cache'; then ok "入口页不使用强缓存"; else bad "入口页缓存策略错误"; fi
check "旧版 app.js 已移除" "$(code "$BASE/$ENTRY/app.js")" "404"
check "不存在的前端资源返回 404" "$(code "$BASE/$ENTRY/assets/not-exist.js")" "404"
check "路径穿越被拒绝" "$(code --path-as-is "$BASE/$ENTRY/../assets/x.js")" "404"
check "错误入口下的 API" "$(code "$BASE/api/overview")" "404"
check "未登录访问 API" "$(code "$BASE/$ENTRY/api/overview")" "401"

check "无斜杠入口跳转" "$(code "$BASE/$ENTRY")" "302"
check "错误入口不能读取资源" "$(code "$BASE/bad/app.js")" "404"
echo "== 登录 =="
LOGIN="$(body -c "$DIR/admin.cookies" -X POST -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d "{\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}" "$BASE/$ENTRY/api/auth/login")"
TOKEN="$(awk '$6=="ws_panel" {print $7}' "$DIR/admin.cookies")"
[ -n "$TOKEN" ] && ok "登录设置 Cookie" || bad "登录失败"
if printf '%s' "$LOGIN" | grep -q '"token"'; then bad "登录响应含明文令牌"; else ok "响应不含令牌"; fi
if printf '%s' "$HOME_HDRS" | grep -qi '^strict-transport-security:'; then ok "启用 HSTS"; else bad "缺少 HSTS"; fi
if body "$BASE/$ENTRY/api/auth/status" | grep -Eq '"(version|panel_name)"'; then bad "未登录泄露信息"; else ok "未登录隐藏信息"; fi
check "携带令牌访问 API" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/overview")" "200"
check "写操作缺少防跨站头" \
  "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}' \
     "$BASE/$ENTRY/api/settings")" "403"
check "错误密码登录" \
  "$(code -X POST -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
     -d "{\"username\":\"$USERNAME\",\"password\":\"wrong-password\"}" "$BASE/$ENTRY/api/auth/login")" "401"

echo "== 登录限速 =="
for _ in 1 2 3 4 5 6; do
  body -X POST -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
    -d "{\"username\":\"$USERNAME\",\"password\":\"wrong-password\"}" "$BASE/$ENTRY/api/auth/login" >/dev/null
done
check "连续失败后被限速" \
  "$(code -X POST -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
     -d "{\"username\":\"$USERNAME\",\"password\":\"wrong-password\"}" "$BASE/$ENTRY/api/auth/login")" "429"

echo "== 审计 =="
AUDIT="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sessions/login-events")"
printf '%s' "$AUDIT" | grep -q '"ok":false' && ok "记录失败登录事件" || bad "缺少失败登录事件"

echo "== 只读账号 =="
body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"ip":"127.0.0.1"}' "$BASE/$ENTRY/api/access/unban" >/dev/null
body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"username":"viewer","password":"Viewer-Pass-123","role":"readonly"}' "$BASE/$ENTRY/api/users" >/dev/null
RLOGIN="$(body -c "$DIR/readonly.cookies" -X POST -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"username":"viewer","password":"Viewer-Pass-123"}' "$BASE/$ENTRY/api/auth/login")"
RTOKEN="$(awk '$6=="ws_panel" {print $7}' "$DIR/readonly.cookies")"
[ -n "$RTOKEN" ] && ok "只读账号登录" || bad "只读账号登录失败"
for endpoint in sessions sessions/login-events logs logs/tail logs/dmesg cron tasks monitor/processes docker/containers/demo/inspect settings users; do
  check "只读账号禁止读取 $endpoint" "$(code -b "$DIR/readonly.cookies" "$BASE/$ENTRY/api/$endpoint")" "403"
done
check "只读账号读取概览" "$(code -H "Authorization: Bearer $RTOKEN" "$BASE/$ENTRY/api/overview")" "200"
check "只读账号访问文件接口" "$(code -H "Authorization: Bearer $RTOKEN" "$BASE/$ENTRY/api/files?path=/")" "403"
check "只读账号执行写操作" \
  "$(code -X POST -H "Authorization: Bearer $RTOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
     -d '{}' "$BASE/$ENTRY/api/settings")" "403"

echo "== 证书中心 =="
CERT_WORK="$DIR/cert-test"
mkdir -p "$CERT_WORK"
cat >"$CERT_WORK/openssl.cnf" <<'EOF'
[req]
distinguished_name=dn
x509_extensions=v3
prompt=no
[dn]
CN=cert-test.example.com
[v3]
subjectAltName=DNS:cert-test.example.com,DNS:*.cert-test.example.com
EOF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$CERT_WORK/privkey.pem" \
  -out "$CERT_WORK/fullchain.pem" -days 30 -config "$CERT_WORK/openssl.cnf" >/dev/null 2>&1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$CERT_WORK/other.key.pem" \
  -out "$CERT_WORK/other.pem" -days 30 -config "$CERT_WORK/openssl.cnf" >/dev/null 2>&1
upload_body() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
print(json.dumps({"domain": sys.argv[1], "cert": open(sys.argv[2]).read(), "key": open(sys.argv[3]).read()}))
PY
}
if [ -s "$CERT_WORK/fullchain.pem" ] && command -v python3 >/dev/null 2>&1; then
  check "手动上传证书" \
    "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
       -d "$(upload_body cert-test.example.com "$CERT_WORK/fullchain.pem" "$CERT_WORK/privkey.pem")" \
       "$BASE/$ENTRY/api/certificates/upload")" "200"
  check "私钥不匹配被拒绝" \
    "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
       -d "$(upload_body cert-test.example.com "$CERT_WORK/fullchain.pem" "$CERT_WORK/other.key.pem")" \
       "$BASE/$ENTRY/api/certificates/upload")" "400"
  check "证书未覆盖域名被拒绝" \
    "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
       -d "$(upload_body other.example.com "$CERT_WORK/fullchain.pem" "$CERT_WORK/privkey.pem")" \
       "$BASE/$ENTRY/api/certificates/upload")" "400"
  check "缺少 DNS 账号的签发被拒绝" \
    "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
       -d '{"domains":["cert-test.example.com"]}' "$BASE/$ENTRY/api/certificates/issue")" "400"
  CERTS="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/certificates")"
  printf '%s' "$CERTS" | grep -q 'cert-test.example.com' && ok "证书列表包含上传证书" || bad "证书列表缺少上传证书: $CERTS"
  printf '%s' "$CERTS" | grep -q '"provider":"manual"' && ok "手动证书标记为 manual" || bad "手动证书来源标记异常"
  CID="$(printf '%s' "$CERTS" | tr '{' '\n' | grep 'cert-test.example.com' | sed -n 's/.*"id":\([0-9]*\).*/\1/p' | head -n1)"
  if [ -n "$CID" ]; then
    VERSIONS="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/certificates/$CID/versions")"
    printf '%s' "$VERSIONS" | grep -q '"active":true' && ok "版本列表标记当前版本" || bad "版本列表异常: $VERSIONS"
    V1="$(printf '%s' "$VERSIONS" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p' | head -n1)"
    check "回滚到已有版本" \
      "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
         -d "{\"version\":\"$V1\"}" "$BASE/$ENTRY/api/certificates/$CID/rollback")" "200"
    check "回滚到不存在的版本被拒绝" \
      "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
         -d '{"version":"v-does-not-exist"}' "$BASE/$ENTRY/api/certificates/$CID/rollback")" "400"
    check "切换自动续期开关" \
      "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
         -d '{"auto_renew":false}' "$BASE/$ENTRY/api/certificates/$CID")" "200"
    check "管理员下载证书" \
      "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/certificates/$CID/download")" "200"
    check "只读账号不能下载证书" \
      "$(code -H "Authorization: Bearer $RTOKEN" "$BASE/$ENTRY/api/certificates/$CID/download")" "403"
    check "只读账号不能下载私钥" \
      "$(code -H "Authorization: Bearer $RTOKEN" "$BASE/$ENTRY/api/certificates/$CID/download?type=key")" "403"
    check "不存在的证书返回 404" \
      "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/certificates/999999/versions")" "404"
    check "只读账号不能绑定面板证书" \
      "$(code -X POST -H "Authorization: Bearer $RTOKEN" -H 'X-Wushang: 1' \
         "$BASE/$ENTRY/api/certificates/$CID/panel")" "403"
    check "绑定面板证书" \
      "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'X-Wushang: 1' \
         "$BASE/$ENTRY/api/certificates/$CID/panel")" "200"
    sleep 2
    check "绑定后面板继续提供服务" \
      "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/certificates")" "200"
  else
    bad "未能解析证书编号: $CERTS"
  fi
else
  echo "  [SKIP] 证书中心（缺少 openssl 或 python3）"
fi

echo "== DNS 解析与自动化 =="
api_post() { code -X POST -H "Authorization: Bearer ${2:-$TOKEN}" -H 'Content-Type: application/json' -H 'X-Wushang: 1' -d "$3" "$BASE/$ENTRY$1"; }
check "记录列表缺少 zone_id" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/dns/records")" "400"
check "记录列表域名不存在" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/dns/records?zone_id=999999")" "404"
check "记录导出域名不存在" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/dns/records/export?zone_id=999999")" "404"
check "记录历史域名不存在" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/dns/records/history?zone_id=999999")" "404"
check "新增记录缺少 zone_id" "$(api_post /api/dns/records '' '{"name":"www","type":"A","value":"1.2.3.4"}')" "400"
check "批量操作域名不存在" "$(api_post /api/dns/records/batch '' '{"zone_id":999999,"op":"delete","ids":[]}')" "404"
check "替换 IP 缺少参数" "$(api_post /api/dns/records/replace-ip '' '{"zone_id":999999,"old_ip":"1.1.1.1","new_ip":"2.2.2.2"}')" "404"
RESOLVE="$(body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"domain":"localhost","type":"A"}' "$BASE/$ENTRY/api/dns/records/check")"
printf '%s' "$RESOLVE" | grep -q '"domain":"localhost"' && ok "解析检测返回结果" || bad "解析检测异常: $RESOLVE"
check "只读账号不能新增 DNS 记录" "$(api_post /api/dns/records "$RTOKEN" '{"zone_id":1,"name":"www","type":"A","value":"1.2.3.4"}')" "403"
check "DDNS 规则列表" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/dns/ddns")" "200"
DDNSLIST="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/dns/ddns")"
printf '%s' "$DDNSLIST" | grep -q '单机模式限制' && ok "DDNS 列表包含离线限制说明" || bad "DDNS 列表缺少说明"
check "DDNS 创建缺少 zone_id" "$(api_post /api/dns/ddns '' '{"name":"home","type":"A"}')" "400"
check "DDNS 创建不存在的域名" "$(api_post /api/dns/ddns '' '{"zone_id":999999,"name":"home","type":"A"}')" "404"
check "只读账号不能创建 DDNS 规则" "$(api_post /api/dns/ddns "$RTOKEN" '{"zone_id":1,"name":"home","type":"A"}')" "403"
check "健康检查列表" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/dns/health")" "200"
check "故障切换策略列表" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/dns/failover")" "200"
FAILOVERLIST="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/dns/failover")"
printf '%s' "$FAILOVERLIST" | grep -q '单机模式限制' && ok "故障切换列表包含离线限制说明" || bad "故障切换列表缺少说明"
check "故障切换创建缺少 zone_id" "$(api_post /api/dns/failover '' '{"name":"www","type":"A","primary_ip":"1.1.1.1"}')" "400"
check "故障切换策略不存在" "$(api_post /api/dns/failover/999999/check '' '{}')" "404"
check "只读账号不能创建故障切换策略" "$(api_post /api/dns/failover "$RTOKEN" '{"zone_id":1}')" "403"

echo "== 任务入口返回任务信息 =="
ACC_ADD="$(body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"type":"generic","name":"smoke-generic","credentials":{"plugin":"dns_manual","env":"A=1"}}' \
  "$BASE/$ENTRY/api/dns/accounts")"
printf '%s' "$ACC_ADD" | grep -q '"sync_task":{' && ok "新增 DNS 账号返回首次同步任务" || bad "新增 DNS 账号缺少同步任务: $ACC_ADD"
ACC_ID="$(printf '%s' "$ACC_ADD" | grep -oE '"id":[0-9]+' | head -n1 | cut -d: -f2)"
if [ -n "$ACC_ID" ]; then
  check "删除测试 DNS 账号" \
    "$(code -X DELETE -H "Authorization: Bearer $TOKEN" -H 'X-Wushang: 1' "$BASE/$ENTRY/api/dns/accounts/$ACC_ID")" "200"
fi
body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"name":"smoke-cron","expr":"0 3 * * *","command":"echo smoke-cron-ok"}' "$BASE/$ENTRY/api/cron" >/dev/null
CRON_ID="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/cron" | tr '{' '\n' | \
  grep '"name":"smoke-cron"' | sed -n 's/.*"id":\([0-9]*\).*/\1/p' | head -n1)"
if [ -n "$CRON_ID" ]; then
  CRON_RUN="$(body -X POST -H "Authorization: Bearer $TOKEN" -H 'X-Wushang: 1' "$BASE/$ENTRY/api/cron/$CRON_ID/run")"
  printf '%s' "$CRON_RUN" | grep -q '"kind":"cron"' && ok "立即执行计划任务返回任务信息" || bad "立即执行计划任务响应异常: $CRON_RUN"
  check "删除测试计划任务" \
    "$(code -X DELETE -H "Authorization: Bearer $TOKEN" -H 'X-Wushang: 1' "$BASE/$ENTRY/api/cron/$CRON_ID")" "200"
else
  bad "未能创建测试计划任务"
fi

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

check "终端拒绝跨站来源" "$(code -H "Authorization: Bearer $TOKEN" -H 'Origin: https://other.invalid' \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "$BASE/$ENTRY/ws/terminal")" "403"
for op in install uninstall; do
  check "工具目录限制 $op" "$(code -H "Authorization: Bearer $TOKEN" -H 'X-Wushang: 1' \
    -H 'Content-Type: application/json' -d '{"id":"tool","package":"wushang-nonexistent-test-pkg"}' \
    "$BASE/$ENTRY/api/software/$op")" "403"
done
check "禁止管理排除的服务" "$(code -H "Authorization: Bearer $TOKEN" -H 'X-Wushang: 1' \
  -H 'Content-Type: application/json' -d '{"unit":"postgresql-test.service","action":"start"}' "$BASE/$ENTRY/api/services/action")" "403"

echo "== Web 服务器管理 =="
WS_STATUS="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/webserver/status?id=nginx")"
check "Web 服务器状态" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/webserver/status?id=nginx")" "200"
printf '%s' "$WS_STATUS" | grep -q '"installed":false' && ok "未安装时状态标记为未安装" || bad "未安装时状态标记错误: $WS_STATUS"
check "模块目录" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/webserver/modules")" "200"
WSDATA="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/webserver/modules")"
printf '%s' "$WSDATA" | grep -q 'http_ssl' && ok "模块目录包含 SSL 模块" || bad "模块目录缺少 SSL 模块"
printf '%s' "$WSDATA" | grep -q '"id":"brotli"' && ok "模块目录包含 OpenResty 常用扩展模块" || bad "模块目录缺少常用扩展模块"
check "自定义模块非法被拒绝" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"id":"nginx","version":"1.26.3","custom_modules":["relative/bad"]}' "$BASE/$ENTRY/api/webserver/install")" "400"
check "版本列表" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/webserver/versions?id=nginx")" "200"
check "非法版本号被拒绝" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"id":"nginx","version":"1.2;rm -rf /"}' "$BASE/$ENTRY/api/webserver/install")" "400"
check "未知 Web 服务器被拒绝" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"id":"apache","version":"1.2.3"}' "$BASE/$ENTRY/api/webserver/install")" "400"
check "未安装时切换版本被拒绝" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"id":"nginx","version":"1.26.3"}' "$BASE/$ENTRY/api/webserver/switch")" "400"
check "未安装时回滚被拒绝" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"id":"nginx"}' "$BASE/$ENTRY/api/webserver/rollback")" "400"
check "未安装时删除版本被拒绝" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"id":"nginx","version":"1.26.3"}' "$BASE/$ENTRY/api/webserver/version/remove")" "400"
check "未安装时开机自启被拒绝" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"id":"nginx","enable":true}' "$BASE/$ENTRY/api/webserver/autostart")" "400"
check "未安装时配置检查被拒绝" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"id":"nginx","content":"events {}"}' "$BASE/$ENTRY/api/webserver/config/test")" "400"
check "主配置历史列表" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/webserver/config/history?id=nginx")" "200"
check "主配置历史版本不存在" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/webserver/config/revision?id=nginx&ts=1")" "404"
check "站点配置历史站点不存在" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sites/999999/config/history")" "404"
check "站点列表接口" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sites")" "200"
check "站点设置接口站点不存在" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sites/999999/settings")" "404"
check "写入不存在站点的设置" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"settings":{"gzip":{"enabled":true}}}' "$BASE/$ENTRY/api/sites/999999/settings")" "404"
check "站点代理规则接口站点不存在" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sites/999999/proxy-rules")" "404"
check "写入不存在站点的代理规则" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"rules":[]}' "$BASE/$ENTRY/api/sites/999999/proxy-rules")" "404"
check "站点历史版本接口站点不存在" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sites/999999/versions")" "404"
check "读取不存在的站点历史版本" "$(code -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sites/999999/versions/1")" "404"
check "回滚不存在的站点历史版本" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"vid":1}' "$BASE/$ENTRY/api/sites/999999/versions/restore")" "404"
check "创建站点缺少域名" "$(code -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"name":"smoke-no-domain"}' "$BASE/$ENTRY/api/sites")" "400"
SELF_MALFORMED="$(body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"domain":"bad domain/host","verify_public":false}' "$BASE/$ENTRY/api/sites/selftest")"
printf '%s' "$SELF_MALFORMED" | grep -q '域名格式无效' && ok "实测建站拒绝非法域名" || bad "实测建站非法域名响应异常: $SELF_MALFORMED"
SELF_BODY="$(body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
  -d '{"domain":"selftest-unmanaged.invalid","ip":"192.0.2.1","verify_public":false}' "$BASE/$ENTRY/api/sites/selftest")"
if printf '%s' "$SELF_BODY" | grep -q '"id":"domain"'; then
  printf '%s' "$SELF_BODY" | grep -q '"ok":false' && ok "实测建站返回分步结果" || bad "实测建站结果标记错误: $SELF_BODY"
else
  bad "实测建站响应缺少步骤明细: $SELF_BODY"
fi

echo "== 站点设置校验 =="
# Settings are validated before anything is written, so these payloads must be
# refused without creating a site. The check only means something when a web
# server is installed (otherwise site creation stops earlier with the same 400).
WS_NOW="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/webserver/status")"
if printf '%s' "$WS_NOW" | grep -q '"installed":true'; then
  S_NAME='{"name":"smoke-settings","domains":["smoke-settings.example.com"],"settings":'
  check "未知的站点设置项被拒绝" "$(api_post /api/sites '' "$S_NAME"'{"bogus":1}}')" "400"
  check "Basic Auth 缺少密码被拒绝" \
    "$(api_post /api/sites '' "$S_NAME"'{"basic_auth":{"enabled":true,"users":[{"user":"alice"}]}}}')" "400"
  check "Basic Auth 明文哈希被拒绝" \
    "$(api_post /api/sites '' "$S_NAME"'{"basic_auth":{"enabled":true,"users":[{"user":"alice","hash":"plain text"}]}}}')" "400"
  check "Basic Auth 用户名非法被拒绝" \
    "$(api_post /api/sites '' "$S_NAME"'{"basic_auth":{"enabled":true,"users":[{"user":"a:b","password":"x"}]}}}')" "400"
  check "Gzip 级别越界被拒绝" "$(api_post /api/sites '' "$S_NAME"'{"gzip":{"level":99}}}')" "400"
  check "静态缓存过期时间非法被拒绝" "$(api_post /api/sites '' "$S_NAME"'{"static_cache":{"expires":"forever"}}}')" "400"
  check "重定向源路径非法被拒绝" "$(api_post /api/sites '' "$S_NAME"'{"redirects":[{"from":"old","to":"/new"}]}}')" "400"
  check "响应头值注入被拒绝" \
    "$(api_post /api/sites '' "$S_NAME"'{"response_headers":[{"k":"X-A","v":"bad;value"}]}}')" "400"
  check "带宽速度非法被拒绝" "$(api_post /api/sites '' "$S_NAME"'{"bandwidth_limit":{"speed":"fast"}}}')" "400"
  check "错误页状态码越界被拒绝" "$(api_post /api/sites '' "$S_NAME"'{"error_pages":[{"code":200,"path":"/x"}]}}')" "400"
  AUTH_ERR="$(body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
    -d "$S_NAME"'{"basic_auth":{"enabled":true,"users":[{"user":"alice"}]}}}' "$BASE/$ENTRY/api/sites")"
  printf '%s' "$AUTH_ERR" | grep -q 'alice.*密码' && ok "Basic Auth 拒绝原因可读" || bad "Basic Auth 拒绝原因异常: $AUTH_ERR"
  LEFT="$(body -H "Authorization: Bearer $TOKEN" "$BASE/$ENTRY/api/sites")"
  printf '%s' "$LEFT" | grep -q 'smoke-settings' && bad "校验失败的请求不应创建站点" || ok "校验失败的请求未创建站点"
else
  echo "  [SKIP] 站点设置校验（未安装 Web 服务器）"
fi

echo "== 网络访问控制 =="
# Settings writes must survive the restrictions under test, so they always carry
# the forwarded client IP and the bound Host header.
set_setting() {
  body -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Wushang: 1' \
    -H 'X-Forwarded-For: 10.1.2.3' -H 'Host: panel.example.com' \
    -d "$1" "$BASE/$ENTRY/api/settings" >/dev/null
}
set_setting '{"panel_allowed_ips":"10.0.0.0/8","panel_trusted_proxies":"127.0.0.1"}'
check "WebSocket 遵守授权 IP" "$(code -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "$BASE/$ENTRY/ws/terminal")" "404"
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
grep -q "用户名：$USERNAME" "$DIR/info.txt" && ok "info 输出随机管理员用户名" || bad "info 用户名异常: $(cat "$DIR/info.txt")"
OLD_ENTRY="$ENTRY"
"$BIN" reset-entry --data-dir "$DIR" >"$DIR/entry.txt" 2>&1
NEW_ENTRY="$(grep -oE '[0-9a-f]{32}' "$DIR/entry.txt" | head -n1)"
[ -n "$NEW_ENTRY" ] && [ "$NEW_ENTRY" != "$OLD_ENTRY" ] && ok "reset-entry 生成新入口" || bad "reset-entry 未更换入口"
"$BIN" doctor --data-dir "$DIR" >"$DIR/doctor.txt" 2>&1
grep -q "诊断通过" "$DIR/doctor.txt" && ok "doctor 诊断通过" || { bad "doctor 失败"; cat "$DIR/doctor.txt"; }
"$BIN" panel --data-dir "$DIR" >"$DIR/legacy.txt" 2>&1
grep -q "已移除" "$DIR/legacy.txt" && ok "panel 子命令已移除" || bad "panel 子命令仍可用"

echo "== 首次启动随机端口 =="
RAND_DIR="$(mktemp -d /tmp/wushang-rand-XXXXXX)"
"$BIN" --data-dir "$RAND_DIR" --bind 127.0.0.1 >"$RAND_DIR/panel.log" 2>&1 &
RAND_PID=$!
for _ in $(seq 1 40); do
  grep -q "面板已启动" "$RAND_DIR/panel.log" && break
  sleep 0.25
done
grep -q "面板已启动" "$RAND_DIR/panel.log" || { cat "$RAND_DIR/panel.log"; bad "随机端口实例未能启动"; }
RAND_PORT="$(sed -n 's/.*127\.0\.0\.1:\([0-9]*\).*/\1/p' "$RAND_DIR/panel.log" | head -n1)"
RAND_USER="$(sed -n 's/.*用户名：//p' "$RAND_DIR/panel.log" | head -n1)"
if [ -n "$RAND_PORT" ] && [ "$RAND_PORT" -ge 10000 ] && [ "$RAND_PORT" -le 32000 ] && [ "$RAND_PORT" != "8888" ] && [ "$RAND_PORT" != "10080" ]; then
  ok "首次启动分配安全随机端口 ($RAND_PORT)"
else
  bad "随机端口异常 ($RAND_PORT)"
fi
[ -n "$RAND_USER" ] && [ "$RAND_USER" != "admin" ] && ok "随机端口实例生成随机用户名 ($RAND_USER)" || bad "随机端口实例用户名异常 ($RAND_USER)"
"$BIN" health --data-dir "$RAND_DIR" && ok "随机端口 health 通过" || bad "随机端口 health 失败"
"$BIN" info --data-dir "$RAND_DIR" >"$RAND_DIR/info.txt" 2>&1
grep -q ":$RAND_PORT/" "$RAND_DIR/info.txt" && ok "info 与随机端口一致" || bad "info 端口不一致: $(cat "$RAND_DIR/info.txt")"
grep -q "用户名：$RAND_USER" "$RAND_DIR/info.txt" && ok "info 与随机用户名一致" || bad "info 用户名不一致: $(cat "$RAND_DIR/info.txt")"
kill "$RAND_PID" 2>/dev/null; wait "$RAND_PID" 2>/dev/null; RAND_PID=""
"$BIN" --data-dir "$RAND_DIR" --bind 127.0.0.1 >"$RAND_DIR/panel2.log" 2>&1 &
RAND_PID=$!
for _ in $(seq 1 40); do
  grep -q "面板已启动" "$RAND_DIR/panel2.log" && break
  sleep 0.25
done
RAND_PORT2="$(sed -n 's/.*127\.0\.0\.1:\([0-9]*\).*/\1/p' "$RAND_DIR/panel2.log" | head -n1)"
check "重启沿用首次随机端口" "$RAND_PORT2" "$RAND_PORT"
kill "$RAND_PID" 2>/dev/null; wait "$RAND_PID" 2>/dev/null; RAND_PID=""

echo
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ]

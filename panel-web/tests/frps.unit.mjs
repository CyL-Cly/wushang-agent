import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildTrafficOption, filterProxies, formatBytes, formatDiscoveryLabel, formatGatewaySummary, formatSaveConfigMessage,
  formatTrafficSummary, gatewayPort, hasNewerVersion, webGatewayPortWarnings,
  portConflictCheck, proxyStatusMeta, proxyTypeMeta, sanitizeSiteName, suggestProxyDomain, suggestProxyTarget, validateMirrorUrl,
} from '../src/utils/frps.ts'

const openResty = {
  installed: true, id: 'openresty', display: 'OpenResty', version: '1.31.1.1', running: true,
  owns_http_80: true, owns_https_443: true, suggested_http_port: 36007, suggested_https_port: 36443,
}

test('区分面板托管、外部服务和不同发现来源，兼容旧状态', () => {
  assert.equal(formatDiscoveryLabel('managed'), '面板托管')
  assert.equal(formatDiscoveryLabel('systemd', true), '面板托管')
  assert.equal(formatDiscoveryLabel('systemd', false), '外部服务 (systemd)')
  assert.equal(formatDiscoveryLabel('path', false), '外部安装 (路径发现)')
  assert.equal(formatDiscoveryLabel('proc', false), '运行进程发现')
  assert.equal(formatDiscoveryLabel('override'), '手动指定路径')
  assert.equal(formatDiscoveryLabel('default'), '默认路径')
  assert.equal(formatDiscoveryLabel('unknown', false), '外部托管')
  assert.equal(formatDiscoveryLabel(), '来源未知')
})

test('反代摘要仅列出检测到的入口和实际配置的 FRPS 端口', () => {
  assert.equal(formatGatewaySummary({ vhost_http_port: 36007, vhost_https_port: 0 }, openResty),
    'OpenResty 1.31.1.1（80 / 443）→ FRPS HTTP :36007 / HTTPS :未配置')
  const nginx = { ...openResty, display: 'Nginx', version: '', owns_http_80: false }
  assert.equal(formatGatewaySummary({ vhost_https_port: 9443 }, nginx),
    'Nginx（443）→ FRPS HTTP :未配置 / HTTPS :9443')
  assert.match(formatGatewaySummary({}, { ...nginx, running: false }), /已停止/)
  assert.match(formatGatewaySummary({}), /未检测到/)
  assert.match(formatGatewaySummary(undefined, openResty), /HTTP :未配置 \/ HTTPS :未配置/)
})

test('网关优先保留已有端口，过滤无效值和前端入口端口', () => {
  assert.equal(gatewayPort('http', { vhost_http_port: 8091 }, openResty), 8091)
  assert.equal(gatewayPort('https', { vhost_https_port: 443 }, { ...openResty, suggested_https_port: 8443 }), 8443)
  assert.equal(gatewayPort('http', { vhost_http_port: 0 }, { ...openResty, suggested_http_port: 443 }), 36007)
  assert.equal(gatewayPort('https', {}, { ...openResty, suggested_https_port: 65536 }), 36443)
})

test('网关提示区分已占用和可能冲突，也检查 HTTP 与 HTTPS 端口交叉填写', () => {
  const cfg = { vhost_http_port: 80, vhost_https_port: 443 }
  const warnings = webGatewayPortWarnings(cfg, openResty)
  assert.equal(warnings.length, 2)
  assert.match(warnings[0], /OpenResty.*已占用 80.*HTTP.*36007/)
  assert.match(warnings[1], /OpenResty.*已占用 443.*HTTPS.*36443/)
  const unconfirmed = { ...openResty, owns_http_80: false, owns_https_443: false }
  const cross = webGatewayPortWarnings({ vhost_http_port: 443, vhost_https_port: 80 }, unconfirmed)
  assert.match(cross[0], /443.*可能.*HTTP.*36007/)
  assert.match(cross[1], /80.*可能.*HTTPS.*36443/)
  assert.equal(webGatewayPortWarnings(cfg, { ...unconfirmed, running: false, owns_http_80: true }).length, 1)
  assert.deepEqual(webGatewayPortWarnings(cfg, { ...unconfirmed, running: false }), [])
  assert.deepEqual(webGatewayPortWarnings(cfg, { ...unconfirmed, installed: false }), [])
  assert.deepEqual(webGatewayPortWarnings(cfg), [])
  assert.deepEqual(webGatewayPortWarnings(undefined, openResty), [])
  assert.deepEqual(webGatewayPortWarnings({ vhost_http_port: 36007, vhost_https_port: 0 }, openResty), [])
})

test('镜像可留空或填写仅含主机和可选端口的 HTTPS 地址', () => {
  for (const value of ['', 'https://mirror.example.com', 'https://mirror.example.com:8443',
    'https://127.0.0.1:443', 'https://[2001:db8::1]:65535']) {
    assert.equal(validateMirrorUrl(value), '', value)
  }
})

test('拒绝 HTTP、路径、查询、片段、用户信息、空白和非法主机或端口', () => {
  for (const value of [
    'http://mirror.example.com', 'https://mirror.example.com/', 'https://mirror.example.com/releases',
    'https://mirror.example.com/a/..', 'https://mirror.example.com?name=frp', 'https://mirror.example.com#tag',
    'https://user@mirror.example.com', 'https://@mirror.example.com', 'https://mirror.example.com\\path',
    ' ', ' https://mirror.example.com', 'https://mirror.example.com ', 'https://mir\tror.example.com',
    'https://', 'https://a..b', 'https://-bad.example', 'https://256.1.1.1', 'https://[invalid]',
    'https://host:', 'https://host:0', 'https://host:65536', 'https://host:abc',
  ]) {
    assert.match(validateMirrorUrl(value), /镜像/, value)
  }
})

test('保存提示按实际重启结果区分已生效和未重启', () => {
  assert.equal(formatSaveConfigMessage({ saved: true, restarted: true }), '配置已保存并重启生效')
  assert.equal(formatSaveConfigMessage({ saved: true, restarted: false }), '配置已保存（当前未重启，服务运行中时请重启生效）')
  assert.match(formatSaveConfigMessage({ saved: false, restarted: false }), /配置未保存/)
  assert.doesNotMatch(formatSaveConfigMessage({ saved: true }), /并重启生效/)
})

test('重启失败提示保留原因，区分已回滚、未回滚及回滚状态未知', () => {
  const failure = { restarted: false, restart_error: '端口占用' }
  assert.match(formatSaveConfigMessage({ ...failure, saved: false, rolled_back: true }), /重启失败.*端口占用.*配置已回滚/)
  assert.match(formatSaveConfigMessage({ ...failure, saved: true, rolled_back: false }), /配置已保存.*重启失败.*端口占用.*配置未回滚/)
  assert.match(formatSaveConfigMessage({ ...failure, saved: true }), /重启失败.*端口占用.*是否已回滚/)
  assert.match(formatSaveConfigMessage({ rolled_back: true }), /配置已回滚/)
})

test('流量按 1024 换算，异常值不会显示成负数或 NaN', () => {
  for (const value of [0, -1, NaN, Infinity]) assert.equal(formatBytes(value), '0 B')
  assert.equal(formatBytes(1023), '1023 B')
  assert.equal(formatBytes(1536), '1.50 KB')
  assert.equal(formatBytes(2 ** 20), '1.00 MB')
  assert.equal(formatBytes(2 ** 30), '1.00 GB')
  assert.equal(formatBytes(2 ** 50), '1024.00 TB')
  assert.equal(formatTrafficSummary(1024, 10), '入站 1.00 KB · 出站 10 B')
})

test('协议和状态标签兼容大小写，未知值保留原意', () => {
  assert.deepEqual(proxyTypeMeta('tcp'), { label: 'TCP', tagType: 'info' })
  assert.equal(proxyTypeMeta('HTTPS').tagType, 'success')
  assert.equal(proxyTypeMeta('sudp').tagType, 'warning')
  assert.deepEqual(proxyTypeMeta('other'), { label: 'OTHER', tagType: 'default' })
  assert.deepEqual(proxyStatusMeta('ONLINE'), { label: '在线', tagType: 'success' })
  assert.deepEqual(proxyStatusMeta('offline'), { label: '离线', tagType: 'default' })
  assert.equal(proxyStatusMeta('error').tagType, 'error')
  assert.equal(proxyStatusMeta('').label, '未知')
})

const tcp = { name: 'Web A', type: 'tcp', status: 'online', remote_port: 8080 }
const http = { name: 'docs', type: 'http', status: 'offline', customDomains: ['a.example.org', 'b.example.org'] }
const https = { name: 'mail', type: 'https', status: 'online', subdomain: 'inbox' }
const ports = { vhost_http_port: 8081, vhost_https_port: 8443 }

test('TCP 使用远程端口，HTTP 和 HTTPS 使用各自的虚拟主机端口', () => {
  assert.equal(suggestProxyTarget(tcp, ports), 'http://127.0.0.1:8080')
  assert.equal(suggestProxyTarget({ ...tcp, remote_port: undefined, conf: { remotePort: 65535 } }), 'http://127.0.0.1:65535')
  assert.equal(suggestProxyTarget(http, ports), 'http://127.0.0.1:8081')
  assert.equal(suggestProxyTarget(https, ports), 'https://127.0.0.1:8443')
  assert.equal(suggestProxyTarget({ ...tcp, suggested_target: 'https://localhost:443' }), 'https://localhost:443')
})

test('端口缺失、禁用、越界或协议不适合 HTTP 反代时不猜测目标', () => {
  assert.equal(suggestProxyTarget(http), '')
  assert.equal(suggestProxyTarget(https, { vhost_https_port: 0 }), '')
  for (const remote_port of [undefined, 0, -1, 65536, NaN, 8.5]) {
    assert.equal(suggestProxyTarget({ ...tcp, remote_port }), '')
  }
  assert.equal(suggestProxyTarget({ ...tcp, type: 'udp' }, ports), '')
})

test('优先使用首个非空自定义域名，其次拼接子域和根域，最后使用服务端提示', () => {
  const mixed = { ...https, customDomains: [' ', ' a.example.org '], suggested_domain: 'fallback.example.org' }
  assert.equal(suggestProxyDomain(mixed, 'example.org'), 'a.example.org')
  assert.equal(suggestProxyDomain(https, '.example.org.'), 'inbox.example.org')
  assert.equal(suggestProxyDomain({ ...tcp, conf: { customDomains: ['app.example.org'] } }), 'app.example.org')
  assert.equal(suggestProxyDomain({ ...tcp, suggested_domain: 'fallback.example.org' }), 'fallback.example.org')
  assert.equal(suggestProxyDomain(https), '')
})

test('站点名过滤路径、空白和控制字符，空值有兜底并限制长度', () => {
  assert.equal(sanitizeSiteName('../ My app__1/..'), 'My-app__1')
  assert.equal(sanitizeSiteName('a\nb\u0000c'), 'a-b-c')
  assert.equal(sanitizeSiteName('中文 / ..'), 'frps-site')
  assert.equal(sanitizeSiteName('x'.repeat(100)), 'x'.repeat(63))
})

test('按今天对齐不等长的流量序列，按时间升序展示并分别汇总', () => {
  const input = Object.freeze([5, NaN, 12])
  assert.deepEqual(buildTrafficOption(input, [6, -2], 'docs'), {
    labels: ['2 天前', '昨天', '今天'], inData: [12, 0, 5], outData: [0, 0, 6], totalIn: 17, totalOut: 6,
  })
  assert.deepEqual(buildTrafficOption([], [0, 9]).inData, [0, 0])
  assert.deepEqual(buildTrafficOption([], []), { labels: [], inData: [], outData: [], totalIn: 0, totalOut: 0 })
})

test('版本号严格比较三段数字，忽略 v 和构建信息', () => {
  assert.equal(hasNewerVersion('v0.9.9', '0.10.0'), true)
  assert.equal(hasNewerVersion('1.0.0', 'v0.99.99'), false)
  assert.equal(hasNewerVersion('v1.2.3+linux', '1.2.3+arm64'), false)
  assert.equal(hasNewerVersion('v1.2.3', 'v1.2.4'), true)
  for (const invalid of ['', 'dev', '1.2', '01.2.3', '1.2.3.4', '1.2.4-01', '2.0.0+']) {
    assert.equal(hasNewerVersion(invalid, '3.0.0'), false)
    assert.equal(hasNewerVersion('0.1.0', invalid), false)
  }
})

test('预发布版本遵守 SemVer 的数字、文本、长度和正式版优先级', () => {
  const versions = ['1.0.0-beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-beta.x', '1.0.0-rc.1', '1.0.0']
  for (const [i, current] of versions.entries()) {
    for (const [j, latest] of versions.entries()) assert.equal(hasNewerVersion(current, latest), j > i)
  }
})

test('同时按名称、域名或端口和类型、状态筛选，保留原始行和顺序', () => {
  const rows = [tcp, http, https]
  assert.deepEqual(filterProxies(rows, '  WEB ', 'all', 'online'), [tcp])
  assert.deepEqual(filterProxies(rows, 'b.Example', 'http', 'all'), [http])
  assert.deepEqual(filterProxies(rows, '8080', 'TCP', ''), [tcp])
  assert.deepEqual(filterProxies(rows, 'inbox', '', 'offline'), [])
  assert.deepEqual(filterProxies(rows, '', 'all', 'online'), [tcp, https])
  assert.equal(filterProxies(rows, '', '', '')[1], http)
})

test('忽略禁用端口和跨协议复用，同时报告 TCP 和 UDP 内部冲突', () => {
  assert.deepEqual(portConflictCheck({}), [])
  assert.deepEqual(portConflictCheck({ bind_port: 7000, kcp_bind_port: 7000, vhost_http_port: 0, vhost_https_port: 0 }), [])
  const warnings = portConflictCheck({ bind_port: 7000, web_server_port: 7000, kcp_bind_port: 7001, quic_bind_port: 7001 })
  assert.equal(warnings.length, 2)
  assert.match(warnings[0], /管理.*监听.*TCP 7000/)
  assert.match(warnings[1], /QUIC.*KCP.*UDP 7001/)
  assert.match(portConflictCheck({ vhost_http_port: 65536 })[0], /HTTP.*65535/)
})

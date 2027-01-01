import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildTrafficOption, filterProxies, formatBytes, formatTrafficSummary, hasNewerVersion, portConflictCheck,
  proxyStatusMeta, proxyTypeMeta, sanitizeSiteName, suggestProxyDomain, suggestProxyTarget,
} from '../src/utils/frps.ts'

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

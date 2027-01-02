import type { FrpsWebServer } from '../api/frps'

export const proxyTypes = ['tcp', 'udp', 'http', 'https', 'stcp', 'sudp', 'xtcp', 'tcpmux'] as const

export interface FrpsPortConfig {
  bind_port?: number
  vhost_http_port?: number
  vhost_https_port?: number
  kcp_bind_port?: number
  quic_bind_port?: number
  web_server_port?: number
}

export interface FrpsSaveResult {
  saved?: boolean
  restarted?: boolean
  restart_error?: string
  rolled_back?: boolean
}

export function formatSaveConfigMessage({ saved, restarted, restart_error, rolled_back }: FrpsSaveResult): string {
  if (rolled_back) {
    return restart_error ? `重启失败（${restart_error}），配置已回滚` : '配置已回滚，修改未生效'
  }
  if (restart_error) {
    const save = saved === false ? '配置未保存' : '配置已保存'
    const rollback = rolled_back === false ? '配置未回滚' : '请确认配置是否已回滚'
    return `${save}，重启失败（${restart_error}），${rollback}`
  }
  if (saved === false) return '配置未保存，请检查配置后重试'
  if (restarted === true) return '配置已保存并重启生效'
  if (restarted === false) return '配置已保存（当前未重启，服务运行中时请重启生效）'
  return '配置已保存，请检查服务重启状态'
}

// 面板的扁平字段和 frps 管理接口的 conf 都可以用来推导访问地址。
interface ProxyAddress {
  remotePort?: number
  customDomains?: string[]
  subdomain?: string
  subDomain?: string
}

export interface FrpsProxyLike extends ProxyAddress {
  name: string
  type: string
  status?: string
  remote_port?: number
  custom_domains?: string[]
  sub_domain?: string
  conf?: ProxyAddress
  suggested_target?: string
  suggested_domain?: string
}

function bytesOrZero(value: number) {
  return Number.isFinite(value) && value > 0 ? value : 0
}

export function formatBytes(bytes: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let n = bytesOrZero(bytes)
  let i = 0
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024
    i++
  }
  return `${n.toFixed(i ? 2 : 0)} ${units[i]}`
}

export function formatTrafficSummary(inBytes: number, outBytes: number): string {
  return `入站 ${formatBytes(inBytes)} · 出站 ${formatBytes(outBytes)}`
}

type TagType = 'info' | 'success' | 'warning' | 'default' | 'error'
const protocolColors: Record<typeof proxyTypes[number], TagType> = {
  tcp: 'info', udp: 'warning', http: 'success', https: 'success',
  stcp: 'info', sudp: 'warning', xtcp: 'default', tcpmux: 'info',
}

export function proxyTypeMeta(type: string): { label: string; tagType: TagType } {
  const key = type.trim().toLowerCase()
  const known = proxyTypes.find((t) => t === key)
  return { label: key.toUpperCase() || '未知', tagType: known ? protocolColors[known] : 'default' }
}

export function proxyStatusMeta(status: string): { label: string; tagType: 'success' | 'default' | 'error' } {
  switch (status.trim().toLowerCase()) {
    case 'online': return { label: '在线', tagType: 'success' }
    case 'offline': return { label: '离线', tagType: 'default' }
    case 'failed':
    case 'error': return { label: '异常', tagType: 'error' }
    default: return { label: status.trim() || '未知', tagType: 'default' }
  }
}

export function proxyRemotePort(proxy: FrpsProxyLike) {
  return proxy.remote_port ?? proxy.remotePort ?? proxy.conf?.remotePort
}

export function proxyDomains(proxy: FrpsProxyLike): string[] {
  const domains = proxy.custom_domains ?? proxy.customDomains ?? proxy.conf?.customDomains ?? []
  return domains.map((value) => value.trim()).filter(Boolean)
}

function subDomain(proxy: FrpsProxyLike) {
  return (proxy.subdomain || proxy.sub_domain || proxy.subDomain || proxy.conf?.subdomain || proxy.conf?.subDomain || '').trim()
}

function validPort(port: number | undefined): port is number {
  return port != null && Number.isInteger(port) && port > 0 && port <= 65535
}

export function formatDiscoveryLabel(source?: string, managed?: boolean): string {
  if (managed === true || (managed == null && source === 'managed')) return '面板托管'
  switch (source) {
    case 'systemd': return '外部服务 (systemd)'
    case 'path': return '外部安装 (路径发现)'
    case 'proc': return '运行进程发现'
    case 'override': return '手动指定路径'
    case 'default': return '默认路径'
    default: return managed === false ? '外部托管' : '来源未知'
  }
}

function webServerName(server: FrpsWebServer) {
  return server.display || server.id || 'OpenResty / Nginx'
}

export function formatGatewaySummary(cfg: FrpsPortConfig = {}, server?: FrpsWebServer): string {
  if (!server?.installed) return '未检测到 OpenResty / Nginx'
  const name = [webServerName(server), server.version].filter(Boolean).join(' ')
  const listeners = [server.owns_http_80 && '80', server.owns_https_443 && '443'].filter(Boolean)
  const entry = server.running ? listeners.join(' / ') || '未监听 80 / 443' : '已停止'
  const label = (port?: number) => validPort(port) ? port : '未配置'
  return `${name}（${entry}）→ FRPS HTTP :${label(cfg.vhost_http_port)} / HTTPS :${label(cfg.vhost_https_port)}`
}

export function gatewayPort(protocol: 'http' | 'https', cfg: FrpsPortConfig, server?: FrpsWebServer): number {
  const current = cfg[`vhost_${protocol}_port`]
  const suggested = server?.[`suggested_${protocol}_port`]
  for (const port of [current, suggested]) {
    if (validPort(port) && port !== 80 && port !== 443) return port
  }
  return protocol === 'http' ? 36007 : 36443
}

export function webGatewayPortWarnings(cfg: FrpsPortConfig = {}, server?: FrpsWebServer): string[] {
  if (!server) return []
  const warnings: string[] = []
  for (const protocol of ['http', 'https'] as const) {
    const port = cfg[`vhost_${protocol}_port`]
    if (port !== 80 && port !== 443) continue
    const owned = port === 80 ? server.owns_http_80 : server.owns_https_443
    if (!owned && !(server.installed && server.running)) continue
    const reason = owned ? `已占用 ${port} 端口` : `正在运行，使用 ${port} 端口可能与站点入口冲突`
    warnings.push(`${webServerName(server)} ${reason}。建议将 FRPS ${protocol.toUpperCase()} 端口改为 ${gatewayPort(protocol, cfg, server)}。`)
  }
  return warnings
}

export function validateMirrorUrl(raw: string): string {
  if (raw === '') return ''
  const error = '镜像地址仅支持 https://主机名[:端口]，不能包含路径、参数、片段、用户信息或空白字符'
  // 先检查原文，避免 URL 解析器自动移除空白、折叠路径或补全主机名。
  const match = /^https:\/\/(\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::([0-9]+))?$/.exec(raw)
  if (!match || raw.length > 4096) return error
  const [, host, port] = match
  if (port && !validPort(Number(port))) return '镜像端口须为 1 至 65535 的整数'
  if (host.startsWith('[')) {
    try {
      new URL(raw)
    } catch {
      return error
    }
  } else {
    const labels = host.split('.')
    if (host.length > 253 || labels.some((s) => !s || s.length > 63 || s.startsWith('-') || s.endsWith('-'))) return error
    if (/^[0-9.]+$/.test(host) && (labels.length !== 4 || labels.some((s) => /^0\d/.test(s) || Number(s) > 255))) return error
  }
  return ''
}

export function suggestProxyTarget(proxy: FrpsProxyLike, cfg: FrpsPortConfig = {}): string {
  if (proxy.suggested_target?.trim()) return proxy.suggested_target.trim()
  const type = proxy.type.toLowerCase()
  const port = type === 'tcp' ? proxyRemotePort(proxy)
    : type === 'http' ? cfg.vhost_http_port
    : type === 'https' ? cfg.vhost_https_port : undefined
  if (!validPort(port)) return ''
  return `${type === 'https' ? 'https' : 'http'}://127.0.0.1:${port}`
}

export function suggestProxyDomain(proxy: FrpsProxyLike, subDomainHost = ''): string {
  const custom = proxyDomains(proxy)[0]
  if (custom) return custom
  const sub = subDomain(proxy).replace(/\.+$/, '')
  const host = subDomainHost.trim().replace(/^\.+|\.+$/g, '')
  return sub && host ? `${sub}.${host}` : proxy.suggested_domain?.trim() || ''
}

export function sanitizeSiteName(proxyName: string): string {
  return proxyName.trim().replace(/[^a-zA-Z0-9_-]+/g, '-').replace(/-+/g, '-')
    .replace(/^[-_]+/, '').slice(0, 63).replace(/[-_]+$/, '') || 'frps-site'
}

// frps 从今天开始返回历史流量。按日对齐后反转，让今天始终位于横轴最右侧。
export function buildTrafficOption(trafficIn: number[], trafficOut: number[], _name?: string) {
  const days = Math.max(trafficIn.length, trafficOut.length)
  const offsets = Array.from({ length: days }, (_, i) => days - 1 - i)
  const labels = offsets.map((day) => day === 0 ? '今天' : day === 1 ? '昨天' : `${day} 天前`)
  const inData = offsets.map((i) => bytesOrZero(trafficIn[i]))
  const outData = offsets.map((i) => bytesOrZero(trafficOut[i]))
  const sum = (values: number[]) => values.reduce((total, value) => total + value, 0)
  return { labels, inData, outData, totalIn: sum(inData), totalOut: sum(outData) }
}

const semver = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/

function parseVersion(value: string) {
  const match = semver.exec(value.trim())
  if (!match) return null
  const pre = match[4]?.split('.') ?? []
  if (pre.some((id) => /^0\d+$/.test(id))) return null
  return { core: match.slice(1, 4), pre }
}

function compareIdentifier(a: string, b: string) {
  const aNumber = /^\d+$/.test(a)
  const bNumber = /^\d+$/.test(b)
  if (aNumber !== bNumber) return aNumber ? -1 : 1
  if (aNumber && a.length !== b.length) return a.length - b.length
  return a === b ? 0 : a < b ? -1 : 1
}

export function hasNewerVersion(current: string, latest: string): boolean {
  const a = parseVersion(current)
  const b = parseVersion(latest)
  if (!a || !b) return false
  for (let i = 0; i < 3; i++) {
    const diff = compareIdentifier(a.core[i], b.core[i])
    if (diff) return diff < 0
  }
  if (!a.pre.length || !b.pre.length) return a.pre.length > 0
  for (let i = 0; i < Math.min(a.pre.length, b.pre.length); i++) {
    const diff = compareIdentifier(a.pre[i], b.pre[i])
    if (diff) return diff < 0
  }
  return a.pre.length < b.pre.length
}

export function filterProxies<T extends FrpsProxyLike>(rows: T[], query: string, typeFilter: string, statusFilter: string): T[] {
  const needle = query.trim().toLowerCase()
  const type = typeFilter.toLowerCase()
  const status = statusFilter.toLowerCase()
  return rows.filter((proxy) => {
    if (type && type !== 'all' && proxy.type.toLowerCase() !== type) return false
    if (status && status !== 'all' && proxy.status?.toLowerCase() !== status) return false
    if (!needle) return true
    return [proxy.name, proxyRemotePort(proxy), ...proxyDomains(proxy), subDomain(proxy),
      proxy.suggested_domain, proxy.suggested_target].some((v) => String(v ?? '').toLowerCase().includes(needle))
  })
}

export const portFields = [
  { key: 'bind_port', label: '客户端监听端口', protocol: 'TCP' },
  { key: 'vhost_http_port', label: 'HTTP 端口', protocol: 'TCP' },
  { key: 'vhost_https_port', label: 'HTTPS 端口', protocol: 'TCP' },
  { key: 'web_server_port', label: '管理端口', protocol: 'TCP' },
  { key: 'kcp_bind_port', label: 'KCP 端口', protocol: 'UDP' },
  { key: 'quic_bind_port', label: 'QUIC 端口', protocol: 'UDP' },
] as const

export function portConflictCheck(cfg: FrpsPortConfig): string[] {
  const used = new Map<string, string>()
  const warnings: string[] = []
  for (const { key, label, protocol } of portFields) {
    const port = cfg[key]
    if (port == null || port === 0) continue
    if (!validPort(port)) {
      warnings.push(`${label}需为 1 至 65535 的整数`)
      continue
    }
    const endpoint = `${protocol} ${port}`
    const other = used.get(endpoint)
    if (other) warnings.push(`${label}与${other}冲突，均使用 ${endpoint}`)
    else used.set(endpoint, label)
  }
  return warnings
}

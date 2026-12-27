import type { Certificate } from '../api/modules'

export type ExpiryLevel = 'expired' | 'critical' | 'warning' | 'ok' | 'unknown'

export interface ExpirySource {
  days_left?: unknown
  expires?: unknown
  not_after?: unknown
  status?: unknown
}

export interface ExpiryInfo {
  daysLeft: number | null
  level: ExpiryLevel
  expired: boolean
  label: string
  shortLabel: string
  tagType: 'success' | 'warning' | 'error' | 'default'
  tooltip: string
}

function toFiniteNumber(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v
  if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v)
  return null
}

function epochSecondsFromExpires(source: ExpirySource): number | null {
  const exp = toFiniteNumber(source.expires)
  if (exp !== null && exp > 0) {
    // 兼容秒级与毫秒级时间戳
    return exp > 1e11 ? exp / 1000 : exp
  }
  return null
}

function epochSecondsFromNotAfter(source: ExpirySource): number | null {
  if (typeof source.not_after === 'string' && source.not_after.trim()) {
    const raw = source.not_after.trim()
    const candidates = [raw, raw.replace(' ', 'T'), raw.replace(/-/g, '/')]
    for (const c of candidates) {
      const ms = Date.parse(c)
      if (!Number.isNaN(ms)) return ms / 1000
    }
  }
  return null
}

export function certDaysLeft(source: ExpirySource, nowSec: number = Date.now() / 1000): number | null {
  const expSec = epochSecondsFromExpires(source) ?? epochSecondsFromNotAfter(source)
  const dl = toFiniteNumber(source.days_left)
  if (dl !== null) {
    // 后端 days_left 使用整数除法，过期不足 24h 时会显示为 0；有精确到期时间时优先用精确差值兜底。
    if (dl === 0 && expSec !== null && expSec < nowSec) return Math.floor((expSec - nowSec) / 86400)
    return Math.trunc(dl)
  }
  if (expSec !== null) return Math.floor((expSec - nowSec) / 86400)
  return null
}

export function certExpiryInfo(source: ExpirySource, nowSec: number = Date.now() / 1000): ExpiryInfo {
  const daysLeft = certDaysLeft(source, nowSec)
  const expSec = epochSecondsFromExpires(source) ?? epochSecondsFromNotAfter(source)
  const status = String(source.status || '')
  const dlExplicit = toFiniteNumber(source.days_left)
  const expired =
    status === 'expired' ||
    (daysLeft !== null && daysLeft < 0) ||
    (dlExplicit === null && expSec !== null && expSec <= nowSec)

  if (expired) {
    const daysText = daysLeft !== null && daysLeft < 0 ? ` ${-daysLeft} 天` : ''
    return {
      daysLeft,
      level: 'expired',
      expired: true,
      label: `已过期${daysText}`,
      shortLabel: '已过期',
      tagType: 'error',
      tooltip: '证书已过期（严重），请立即续期或重新部署',
    }
  }
  if (daysLeft === null) {
    return {
      daysLeft: null,
      level: 'unknown',
      expired: false,
      label: '-',
      shortLabel: '-',
      tagType: 'default',
      tooltip: '暂无到期时间（可能尚未签发完成）',
    }
  }
  if (daysLeft < 15) {
    return {
      daysLeft,
      level: 'critical',
      expired: false,
      label: `紧急 ${daysLeft} 天`,
      shortLabel: `剩 ${daysLeft} 天`,
      tagType: 'error',
      tooltip: `证书不足 15 天到期（剩余 ${daysLeft} 天），建议立即检查续期`,
    }
  }
  if (daysLeft < 30) {
    return {
      daysLeft,
      level: 'warning',
      expired: false,
      label: `临期 ${daysLeft} 天`,
      shortLabel: `剩 ${daysLeft} 天`,
      tagType: 'warning',
      tooltip: `证书不足 30 天到期（剩余 ${daysLeft} 天）`,
    }
  }
  return {
    daysLeft,
    level: 'ok',
    expired: false,
    label: `正常 ${daysLeft} 天`,
    shortLabel: `剩 ${daysLeft} 天`,
    tagType: 'success',
    tooltip: `证书状态正常，剩余 ${daysLeft} 天`,
  }
}

function sortRank(source: ExpirySource, nowSec: number): number {
  const info = certExpiryInfo(source, nowSec)
  if (info.expired) return -1e9 + (info.daysLeft ?? 0)
  return info.daysLeft === null ? Number.POSITIVE_INFINITY : info.daysLeft
}

export function compareCertExpiry(a: ExpirySource & { domain?: string }, b: ExpirySource & { domain?: string }): number {
  const now = Date.now() / 1000
  const ra = sortRank(a, now)
  const rb = sortRank(b, now)
  if (ra !== rb) return ra - rb
  return String(a.domain || '').localeCompare(String(b.domain || ''))
}

export function stripHostPort(value: string): string {
  let s = String(value || '').trim().toLowerCase()
  if (s.startsWith('*.')) return s
  s = s.replace(/:\d+$/, '')
  return s.replace(/\.+$/, '')
}

export function domainMatchesPattern(host: string, pattern: string): boolean {
  const h = stripHostPort(host)
  const p = stripHostPort(pattern)
  if (!h || !p) return false
  if (p.startsWith('*.')) {
    const suffix = p.slice(1)
    return h.endsWith(suffix) && h.length > suffix.length && h.split('.').length === p.split('.').length
  }
  return h === p
}

export function certPatterns(cert: Partial<Certificate> & Record<string, any>): string[] {
  const set = new Set<string>()
  const push = (raw: unknown) => {
    const s = stripHostPort(String(raw || '').trim())
    if (s && s.includes('.')) set.add(s)
  }
  push(cert.domain)
  for (const field of [cert.san, cert.covers]) {
    if (typeof field !== 'string') continue
    for (const token of field.split(/[,，、\s]+/)) push(token)
  }
  return Array.from(set)
}

export function isWildcardCert(cert: Partial<Certificate> & Record<string, any>): boolean {
  return certPatterns(cert).some((p) => p.startsWith('*.'))
}

export function sslModeLabel(mode: unknown, forceHttps?: boolean, source?: string): string {
  const m = String(mode || '').toLowerCase()
  const map: Record<string, string> = {
    self_signed: '自签证书',
    custom: '自定义证书',
    letsencrypt: 'ACME 证书',
    dns: '托管证书',
    manual: source === 'baota' ? '宝塔证书' : '手动证书',
  }
  if (map[m]) return map[m]
  if (m && m !== 'off') return m
  if (forceHttps) return 'HTTPS'
  return ''
}

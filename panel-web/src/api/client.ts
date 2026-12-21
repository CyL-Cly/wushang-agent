// Single HTTP entry point for the whole frontend. Every request is prefixed
// with the random security entry (the first path segment of the current URL),
// and state-changing requests carry the X-Wushang header expected by the server.

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

let unauthorizedHandler: (() => void) | null = null
export function onUnauthorized(fn: () => void) {
  unauthorizedHandler = fn
}

export function entryPrefix(): string {
  const first = window.location.pathname.split('/').filter(Boolean)[0] || ''
  return first ? '/' + first : ''
}

export function apiUrl(path: string, query?: Record<string, string | number | undefined | null>): string {
  let url = entryPrefix() + path
  if (query) {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v))
    }
    const s = qs.toString()
    if (s) url += '?' + s
  }
  return url
}

export function wsUrl(path: string, query?: Record<string, string | number | undefined>): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  return proto + '//' + window.location.host + apiUrl(path, query)
}

interface RequestOptions {
  method?: string
  body?: unknown
  query?: Record<string, string | number | undefined | null>
  silent401?: boolean
}

async function parseResponse<T>(res: Response, silent401?: boolean): Promise<T> {
  let payload: { ok?: boolean; data?: T; error?: string } | null = null
  try {
    payload = await res.json()
  } catch {
    payload = null
  }
  if (res.status === 401 && !silent401) {
    if (unauthorizedHandler) unauthorizedHandler()
  }
  if (!res.ok || !payload || payload.ok === false) {
    const msg = payload && payload.error ? payload.error : `请求失败（HTTP ${res.status}）`
    throw new ApiError(msg, res.status)
  }
  return (payload.data ?? {}) as T
}

const TAB_ID = (() => {
  try {
    const bytes = new Uint8Array(8)
    crypto.getRandomValues(bytes)
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  } catch {
    return Math.random().toString(16).slice(2) + Date.now().toString(16)
  }
})()

export function getTabId(): string {
  return TAB_ID
}

export function reportPresence(visible: boolean): void {
  try {
    void fetch(apiUrl('/api/monitor/presence'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Wushang': '1' },
      body: JSON.stringify({ tab_id: TAB_ID, visible }),
      credentials: 'same-origin',
      keepalive: true,
    }).catch(() => {
      // ignore transient network errors on background/unload signals
    })
  } catch {
    // ignore
  }
}

export async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = (opts.method || 'GET').toUpperCase()
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json'
    headers['X-Wushang'] = '1'
  }
  if (typeof document !== 'undefined' && document.visibilityState === 'visible') {
    headers['X-Panel-Tab'] = TAB_ID
    headers['X-Panel-Visible'] = '1'
  }
  let res: Response
  try {
    res = await fetch(apiUrl(path, opts.query), {
      method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      credentials: 'same-origin',
      cache: 'no-store',
    })
  } catch {
    throw new ApiError('无法连接面板服务，请检查网络或服务状态', 0)
  }
  return parseResponse<T>(res, opts.silent401)
}

// Raw-body upload (file manager). The server reads the request body verbatim,
// so the body must not be wrapped in JSON.
export async function upload<T>(
  path: string,
  query: Record<string, string | number | undefined | null>,
  body: Blob | ArrayBuffer | string,
  contentType = 'application/octet-stream',
): Promise<T> {
  let res: Response
  try {
    res = await fetch(apiUrl(path, query), {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': contentType, 'X-Wushang': '1' },
      body,
      credentials: 'same-origin',
      cache: 'no-store',
    })
  } catch {
    throw new ApiError('无法连接面板服务，请检查网络或服务状态', 0)
  }
  return parseResponse<T>(res)
}

export function get<T>(path: string, query?: Record<string, string | number | undefined | null>) {
  return request<T>(path, { query })
}
export function post<T>(path: string, body: unknown = {}, query?: Record<string, string | number | undefined | null>) {
  return request<T>(path, { method: 'POST', body, query })
}
export function del<T>(path: string, body: unknown = {}, query?: Record<string, string | number | undefined | null>) {
  return request<T>(path, { method: 'DELETE', body, query })
}

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message
  if (e instanceof Error) return e.message
  return String(e)
}

export function formatBytes(n: number | null | undefined, digits = 2): string {
  const v = Number(n || 0)
  if (!isFinite(v) || v <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let i = 0
  let x = v
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024
    i++
  }
  return x.toFixed(i === 0 ? 0 : digits) + ' ' + units[i]
}

export function formatDuration(seconds: number | null | undefined): string {
  let s = Math.max(0, Math.floor(Number(seconds || 0)))
  const d = Math.floor(s / 86400)
  s -= d * 86400
  const h = Math.floor(s / 3600)
  s -= h * 3600
  const m = Math.floor(s / 60)
  s -= m * 60
  if (d > 0) return `${d} 天 ${h} 小时`
  if (h > 0) return `${h} 小时 ${m} 分`
  if (m > 0) return `${m} 分 ${s} 秒`
  return `${s} 秒`
}

export function formatTime(ts: number | string | null | undefined): string {
  if (!ts) return '-'
  const d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts)
  if (isNaN(d.getTime())) return String(ts)
  const p = (x: number) => String(x).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

export function formatRate(bytesPerSec: number | null | undefined): string {
  return formatBytes(bytesPerSec || 0, 1) + '/s'
}
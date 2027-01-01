export type TaskLogLevelFilter = 'all' | 'warn' | 'error'
export type LogLineLevel = 'error' | 'warn' | 'info'

export interface LogLineItem {
  text: string
  rawIndex: number
  level: LogLineLevel
}

const ERROR_TAG_RE =
  /(?:\[\s*(?:error|err|fatal)\s*\]|\b(?:error|fatal)\s*:|level\s*=\s*(?:error|fatal)|\[\s*错误\s*\]|错误[:：]|失败[:：]|panic:|\bTraceback\b|\bE:\s)/i
const ERROR_BODY_RE = /\b(?:errors?|fatal|failed|failures?|exception|rate[-_ ]?limit(?:ed|ing|s)?|too many requests|time[-_ ]?out|timed out)\b|失败|错误|限流|超时/i
const EXIT_RE = /(?:退出码|\bexit(?:ed with)?[ _-]code\b)\s*(?:[:：=为]\s*)?([+-]?\d+)?/gi
const WARN_TAG_RE =
  /(?:\[\s*(?:warn|warning)\s*\]|\b(?:warn|warning)\s*:|level\s*=\s*warn(?:ing)?|\[\s*警告\s*\]|警告[:：]|\bW:\s)/i

export function logLineLevel(line: string): LogLineLevel {
  if (!line) return 'info'
  if (ERROR_TAG_RE.test(line)) return 'error'
  if (WARN_TAG_RE.test(line)) return 'warn'
  // 同一行可能同时包含成功统计和真正的错误，不能直接跳过整行。
  const cleaned = line.replace(/\b0\s+(?:errors?|failed|failures?)\b/gi, '')
  if (ERROR_BODY_RE.test(cleaned) || /\b(?:HTTP(?:\/\d(?:\.\d)?)?|status)[:= ]+429\b/i.test(cleaned)) return 'error'
  for (const [, code] of cleaned.matchAll(EXIT_RE)) {
    if (code === undefined || Number(code) !== 0) return 'error'
  }
  if (/\b(?:warn|warning)\b/i.test(cleaned) || /警告/.test(cleaned)) return 'warn'
  return 'info'
}

export function splitLogLines(log: string): string[] {
  if (!log) return []
  const lines = String(log).split(/\r?\n/)
  while (lines.length && lines[lines.length - 1] === '') lines.pop()
  return lines
}

export function matchesLogLevel(level: LogLineLevel, filter: TaskLogLevelFilter): boolean {
  if (filter === 'all') return true
  if (filter === 'error') return level === 'error'
  return level === 'warn' || level === 'error'
}

export function matchesLogKeyword(line: string, keyword: string): boolean {
  const terms = keyword
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
  if (!terms.length) return true
  const lower = line.toLowerCase()
  return terms.every((t) => lower.includes(t))
}

export function toLogLineItems(log: string): LogLineItem[] {
  return splitLogLines(log).map((text, rawIndex) => ({ text, rawIndex, level: logLineLevel(text) }))
}

export function nextErrorLine(errors: LogLineItem[], current: number | null): LogLineItem | undefined {
  return errors.find((line) => current === null || line.rawIndex > current) ?? errors[0]
}

// 保持渲染上限，同时允许定位到窗口之外的错误行。
export function logWindow(items: LogLineItem[], limit: number, target: number | null): LogLineItem[] {
  if (items.length <= limit) return items
  const index = target === null ? -1 : items.findIndex((line) => line.rawIndex === target)
  const lastStart = items.length - limit
  const start = index < 0 ? lastStart : Math.max(0, Math.min(lastStart, index - Math.floor(limit / 2)))
  return items.slice(start, start + limit)
}

export function filterLogItems(
  items: LogLineItem[],
  keyword: string,
  level: TaskLogLevelFilter,
): LogLineItem[] {
  if (!keyword.trim()) return level === 'all' ? items : items.filter((it) => matchesLogLevel(it.level, level))
  return items.filter((it) => matchesLogLevel(it.level, level) && matchesLogKeyword(it.text, keyword))
}

export function highlightSegments(text: string, keyword: string): Array<{ text: string; hit: boolean }> {
  const terms = keyword
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
  if (!terms.length) return [{ text, hit: false }]
  const lower = text.toLowerCase()
  const marks: boolean[] = new Array(text.length).fill(false)
  for (const term of terms) {
    let idx = lower.indexOf(term)
    let guard = 0
    while (idx !== -1 && guard++ < 500) {
      for (let i = idx; i < Math.min(text.length, idx + term.length); i++) marks[i] = true
      idx = lower.indexOf(term, idx + term.length)
    }
  }
  const out: Array<{ text: string; hit: boolean }> = []
  let start = 0
  for (let i = 1; i <= text.length; i++) {
    if (i === text.length || marks[i] !== marks[start]) {
      out.push({ text: text.slice(start, i), hit: marks[start] })
      start = i
    }
  }
  return out
}

export type TaskLogLevelFilter = 'all' | 'warn' | 'error'
export type LogLineLevel = 'error' | 'warn' | 'info'

export interface LogLineItem {
  text: string
  rawIndex: number
  level: LogLineLevel
}

const ERROR_TAG_RE =
  /(?:\[\s*(?:error|err|fatal)\s*\]|\b(?:error|fatal)\s*:|level\s*=\s*(?:error|fatal)|\[\s*错误\s*\]|错误[:：]|失败[:：]|panic:|\bTraceback\b|\bE:\s)/i
const ERROR_BODY_RE = /\b(?:failed to|failure|exception|exit code [1-9]\d*|exited with code [1-9]\d*)\b/i
const WARN_TAG_RE =
  /(?:\[\s*(?:warn|warning)\s*\]|\b(?:warn|warning)\s*:|level\s*=\s*warn(?:ing)?|\[\s*警告\s*\]|警告[:：]|\bW:\s)/i

export function logLineLevel(line: string): LogLineLevel {
  if (!line) return 'info'
  if (ERROR_TAG_RE.test(line)) return 'error'
  // 排除 "0 failed, 0 errors" 这类通过统计，避免误判为错误日志。
  const cleaned = line.replace(/\b0\s+(?:errors?|failed|failures?)\b/gi, '')
  if (ERROR_BODY_RE.test(cleaned) || /(?:编译失败|连接失败|安装失败|续期失败|签发失败|任务失败|超时失败)/.test(cleaned)) return 'error'
  if (WARN_TAG_RE.test(line)) return 'warn'
  if (/\b(?:warn|warning)\b/i.test(cleaned) || /警告/.test(cleaned)) return 'warn'
  if (/\b(?:error|fatal)\b/i.test(cleaned) || /(?:失败|错误)/.test(cleaned)) return 'error'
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

export function filterLogItems(
  items: LogLineItem[],
  keyword: string,
  level: TaskLogLevelFilter,
): LogLineItem[] {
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

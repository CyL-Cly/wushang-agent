import type { AcmeOrder, Certificate } from '../api/modules'

export function groupCertOrders(orders?: AcmeOrder[]) {
  const groups = new Map<number, AcmeOrder[]>()
  if (!Array.isArray(orders)) return groups
  for (const order of orders) {
    const id = Number(order.cert_id)
    if (!Number.isSafeInteger(id) || id <= 0) continue
    const group = groups.get(id) ?? []
    group.push(order)
    groups.set(id, group)
  }
  return groups
}

export function orderStatus(status: string) {
  switch (status) {
    case 'success':
    case 'succeeded':
    case 'issued':
      return { label: '成功', type: 'success' } as const
    case 'failed':
    case 'error':
    case 'rate_limited':
      return { label: '失败', type: 'error' } as const
    case 'pending':
    case 'queued':
      return { label: '等待中', type: 'warning' } as const
    case 'running':
    case 'processing':
    case 'issuing':
      return { label: '进行中', type: 'info' } as const
    case 'cancelled':
    case 'canceled':
      return { label: '已取消', type: 'default' } as const
    default:
      return { label: status || '未知', type: 'default' } as const
  }
}

export function orderTimeline(orders?: AcmeOrder[]) {
  if (!Array.isArray(orders)) return []
  return orders
    .map((order) => {
      const state = orderStatus(order.status)
      const kindLabel = order.kind === 'issue' ? '签发' : order.kind === 'renew' ? '续期' : order.kind || '订单'
      const hasFailure = state.type === 'error' || Number(order.next_retry) > 0
      const reason = order.last_error?.trim() || (hasFailure ? order.message?.trim() : '')
      return { ...order, kindLabel, state, reason }
    })
    .sort((a, b) => (b.updated || 0) - (a.updated || 0) || (b.id || 0) - (a.id || 0))
}

export function latestRenewal(
  cert: Pick<Certificate, 'status' | 'last_renew_result' | 'last_error' | 'message' | 'next_retry'>,
  latest?: ReturnType<typeof orderTimeline>[number],
) {
  // A recovered certificate must not inherit a previous order's error or retry deadline.
  if (latest?.state.type === 'success') return { reason: '', retryAt: 0 }
  const retryAt = Number((latest ? latest.next_retry : cert.next_retry) || 0)
  const failed = latest
    ? latest.state.type === 'error'
    : cert.status === 'failed' || orderStatus(cert.last_renew_result).type === 'error'
  const reason = latest?.reason || (!latest && cert.last_error?.trim()) || ((failed || retryAt > 0) && cert.message?.trim()) || ''
  return { reason, retryAt }
}

// API timestamps and now are Unix seconds.
export function formatCooldown(retryAt: number, now: number) {
  const seconds = Math.ceil(retryAt - now)
  if (!Number.isFinite(seconds) || seconds <= 0) return ''
  if (seconds < 60) return `限流冷却中 · ${seconds} 秒后重试`
  const minutes = Math.ceil(seconds / 60)
  const hours = Math.floor(minutes / 60)
  const remainder = minutes % 60
  const time = [hours && `${hours} 小时`, remainder && `${remainder} 分钟`].filter(Boolean).join(' ')
  return `限流冷却中 · 约 ${time}后重试`
}

type RenewRow = Pick<Certificate, 'id' | 'domain' | 'provider' | 'auto_renew'>

export function autoRenewTargets(rows: RenewRow[], enabled: boolean) {
  return rows.filter((row) => row.provider !== 'manual' && row.auto_renew !== enabled)
}

export async function runAutoRenewBatch(
  rows: RenewRow[],
  enabled: boolean,
  update: (id: number, enabled: boolean) => Promise<void>,
  progress: (done: number, total: number) => void,
) {
  // Freeze the work list before the first request, even if filters or row values change.
  const targets = autoRenewTargets(rows, enabled)
  const failures: { id: number; domain: string; error: unknown }[] = []
  progress(0, targets.length)
  for (const [index, row] of targets.entries()) {
    try {
      await update(row.id, enabled)
    } catch (error) {
      failures.push({ id: row.id, domain: row.domain, error })
    }
    progress(index + 1, targets.length)
  }
  return { succeeded: targets.length - failures.length, skipped: rows.length - targets.length, failures }
}

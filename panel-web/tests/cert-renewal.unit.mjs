import assert from 'node:assert/strict'
import test from 'node:test'
import {
  autoRenewTargets,
  formatCooldown,
  groupCertOrders,
  latestRenewal,
  orderTimeline,
  runAutoRenewBatch,
} from '../src/utils/certRenewal.ts'

test('冷却倒计时按秒、分钟和小时显示，到点即隐藏', () => {
  const now = 1_800_000_000
  assert.equal(formatCooldown(now + 7200, now), '限流冷却中 · 约 2 小时后重试')
  assert.equal(formatCooldown(now + 3601, now), '限流冷却中 · 约 1 小时 1 分钟后重试')
  assert.equal(formatCooldown(now + 61, now), '限流冷却中 · 约 2 分钟后重试')
  assert.equal(formatCooldown(now + 1, now + 0.9), '限流冷却中 · 1 秒后重试')
  for (const deadline of [now, now - 1, 0, undefined, NaN]) assert.equal(formatCooldown(deadline, now), '')
})

test('订单时间线保留历史失败，后续成功不继承旧错误和冷却', () => {
  const failed = { id: 3, kind: 'renew', status: 'failed', attempts: 18, updated: 40, next_retry: 900, last_error: '限流' }
  const succeeded = { id: 4, kind: 'renew', status: 'succeeded', attempts: 1, updated: 40 }
  const issued = { id: 1, kind: 'issue', status: 'success', updated: 20 }
  const input = [issued, failed, succeeded]
  const orders = orderTimeline(input)
  assert.deepEqual(orders.map((item) => [item.id, item.kindLabel, item.state.label, item.state.type]), [
    [4, '续期', '成功', 'success'],
    [3, '续期', '失败', 'error'],
    [1, '签发', '成功', 'success'],
  ])
  assert.equal(orders[1].reason, '限流')
  assert.equal(orders[1].attempts, 18)
  assert.equal(orders[1].next_retry, 900)
  assert.deepEqual(input.map((item) => item.id), [1, 3, 4])
  const cert = { status: 'issued', message: '旧错误', last_error: '旧错误', next_retry: 900 }
  assert.deepEqual(latestRenewal(cert, orders[0]), { retryAt: 0, reason: '' })
  assert.deepEqual(latestRenewal(cert, orders[1]), { retryAt: 900, reason: '限流' })
})

test('按更新时间优先，当前错误优先于证书消息，未知状态保留原文', () => {
  const orders = orderTimeline([
    { id: 8, status: 'waiting_dns', updated: 10 },
    { id: 7, status: 'failed', kind: 'issue', updated: 15, message: '域名校验失败', next_retry: 60 },
  ])
  assert.deepEqual(latestRenewal({ status: 'failed', message: '旧错误' }, orders[0]), {
    retryAt: 60, reason: '域名校验失败',
  })
  assert.equal(orders[1].state.label, 'waiting_dns')
  assert.equal(orders[1].state.type, 'default')
  assert.deepEqual(orderTimeline(), [])
  assert.deepEqual(latestRenewal({ status: 'failed', message: '证书错误' }), { retryAt: 0, reason: '证书错误' })
  assert.equal(latestRenewal({ status: 'issued', message: '完成' }).reason, '')
})

test('共享订单按证书隔离，不把无归属的记录显示给其他域名', () => {
  const groups = groupCertOrders([{ id: 1, cert_id: 2 }, { id: 2 }, { id: 3, cert_id: 3 }, { id: 4, cert_id: 2 }])
  assert.equal(groups.size, 2)
  assert.deepEqual(groups.get(2).map((order) => order.id), [1, 4])
  assert.deepEqual(groups.get(3).map((order) => order.id), [3])
  assert.equal(groupCertOrders().size, 0)
})

test('等待重试时展示订单消息，未返回订单的旧响应仍能显示续期失败', () => {
  const cert = { status: 'issued', last_renew_result: 'failed', message: '续期失败', next_retry: 50 }
  const [pending] = orderTimeline([{ kind: 'renew', status: 'pending', next_retry: 80, message: '稍后重试' }])
  assert.deepEqual(latestRenewal(cert, pending), { retryAt: 80, reason: '稍后重试' })
  assert.deepEqual(latestRenewal(cert), { retryAt: 50, reason: '续期失败' })
  const [running] = orderTimeline([{ kind: 'renew', status: 'running' }])
  assert.deepEqual(latestRenewal(cert, running), { retryAt: 0, reason: '' })
})

function cert(id, enabled, provider = 'dns') {
  return { id, domain: `site-${id}.test`, provider, auto_renew: enabled }
}

test('批量关闭串行执行，部分失败继续处理，跳过手动和无需变更的证书', async () => {
  const rows = [cert(1, true), cert(2, false), cert(3, true, 'manual'), cert(4, true), cert(5, true)]
  const calls = []
  const progress = []
  const failure = new Error('修改失败')
  let active = 0
  let peak = 0
  const result = await runAutoRenewBatch(rows, false, async (id, enabled) => {
    calls.push([id, enabled])
    peak = Math.max(peak, ++active)
    await Promise.resolve()
    active--
    if (id === 4) throw failure
  }, (done, total) => progress.push([done, total]))
  assert.equal(peak, 1)
  assert.deepEqual(calls, [[1, false], [4, false], [5, false]])
  assert.deepEqual(progress, [[0, 3], [1, 3], [2, 3], [3, 3]])
  assert.deepEqual(result, { succeeded: 2, skipped: 2, failures: [{ id: 4, domain: 'site-4.test', error: failure }] })
  assert.deepEqual(autoRenewTargets(rows, true).map((row) => row.id), [2])
})

test('批量开启仅提交必要改动，全跳过时不发送请求', async () => {
  const calls = []
  const update = async (id, value) => { calls.push([id, value]) }
  const selected = [cert(1, false), cert(2, false, 'manual')]
  const enabled = await runAutoRenewBatch(selected, true, update, () => {})
  assert.deepEqual(enabled, { succeeded: 1, skipped: 1, failures: [] })
  const skipped = await runAutoRenewBatch(selected, false, update, () => {})
  assert.deepEqual(skipped, { succeeded: 0, skipped: 2, failures: [] })
  assert.deepEqual(calls, [[1, true]])
})

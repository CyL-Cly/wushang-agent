import assert from 'node:assert/strict'
import test from 'node:test'
import { ddnsRemediation } from '../src/utils/ddnsRemediation.ts'
import { panelDiagnostics, summarizePanelHealth } from '../src/utils/panelHealth.ts'
import { countTasks } from '../src/utils/taskCenter.ts'
import { latestRenewal, orderStatus } from '../src/utils/certRenewal.ts'

const now = 1_800_000_000

test('只有成功读取的空备份列表才表示需要首次备份', () => {
  assert.deepEqual(summarizePanelHealth(null, null), { backupCount: null, certs: null })
  assert.equal(summarizePanelHealth({}, []).backupCount, null)
  assert.deepEqual(summarizePanelHealth([], []), {
    backupCount: 0, certs: { issued: 0, expiring: 0, expired: 0, failed: 0 },
  })
  assert.equal(summarizePanelHealth([{}, {}], null).backupCount, 2)
})

test('证书摘要与证书页的 30 天边界一致，区分过期、临期和失败', () => {
  const rows = [
    { status: 'issued', days_left: 30 },
    { status: 'issued', days_left: 29, last_renew_result: 'failed' },
    { status: 'issued', expires: now + 4 * 86400 },
    { status: 'issued', expires: now - 5, days_left: 0 },
    { status: 'issued', expires: 0 },
    { status: 'failed', last_renew_result: 'failed' },
    { status: 'expired' },
    { status: 'issuing', days_left: 2 },
  ]
  assert.deepEqual(summarizePanelHealth(null, rows, now).certs, { issued: 5, expiring: 2, expired: 2, failed: 2 })
})

test('没有订单数组时，直接使用证书接口的续期结果，不把计划续期时间当成冷却', () => {
  const row = { status: 'issued', last_renew: now, last_renew_result: 'failed', next_renew: now + 60, message: '验证失败' }
  assert.equal(orderStatus(row.last_renew_result).label, '失败')
  assert.deepEqual(latestRenewal(row), { reason: '验证失败', retryAt: 0 })
  assert.equal(summarizePanelHealth([], [{ ...row, last_renew_result: 'success' }]).certs.failed, 0)
})

test('旧版或不完整的诊断不显示伪零，保留真实的零值和大文件大小', () => {
  assert.deepEqual(panelDiagnostics(), { db: null, wal: null, rss: null, rows: null, cooldown: null })
  assert.deepEqual(panelDiagnostics({ db_bytes: 2 ** 33, wal_bytes: 0, rss_bytes: 75 * 2 ** 20, monitor_rows: 40346, cert_cooldown_count: 2 }),
    { db: 2 ** 33, wal: 0, rss: 75 * 2 ** 20, rows: 40346, cooldown: 2 })
  assert.deepEqual(panelDiagnostics({ db_bytes: -1, wal_bytes: Infinity, rss_bytes: '0', monitor_rows: 2.5, cert_cooldown_count: 0 }),
    { db: null, wal: null, rss: null, rows: null, cooldown: 0 })
})

test('任务摘要沿用任务中心的失败和活跃分类，等待重试不重复计为失败', () => {
  const result = countTasks([{ state: 'retry_wait', status: 2 }, { state: 'interrupted' }, { status: 2 }, { state: 'running' }])
  assert.equal(result.active, 2)
  assert.equal(result.failed, 2)
})

test('DDNS 鉴权、权限和网络故障各有对应建议，原始消息不进入建议', () => {
  for (const reason of ['Cloudflare：Authentication error', 'Invalid token', 'HTTP 401', '认证失败']) {
    const tip = ddnsRemediation(false, reason)
    assert.match(tip, /DNS 账号.*轮换/)
    assert.ok(!tip.includes(reason))
  }
  assert.match(ddnsRemediation(false, '403 Forbidden'), /目标区域.*编辑权限/)
  assert.equal(ddnsRemediation(0, 'Cloudflare：Authentication error'), ddnsRemediation(false, '401'))
  for (const reason of ['timeout', 'ETIMEDOUT', 'connection timed out', '请求超时']) {
    assert.match(ddnsRemediation(false, reason), /网络连接.*重试/)
  }
})

test('DDNS 成功、未知状态、无结果和无关数字都不显示建议', () => {
  assert.equal(ddnsRemediation(true, 'HTTP 403'), '')
  assert.equal(ddnsRemediation(1, 'HTTP 403'), '')
  assert.equal(ddnsRemediation(undefined, 'HTTP 401'), '')
  for (const reason of [undefined, '', '记录 14031 不存在', '未检测到地址变化']) {
    assert.equal(ddnsRemediation(false, reason), '')
  }
})

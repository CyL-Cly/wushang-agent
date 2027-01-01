import assert from 'node:assert/strict'
import test from 'node:test'
import { countTasks, filterTasks, formatDuration, runDuration, taskFilters, taskRuns } from '../src/utils/taskCenter.ts'
import { filterLogItems, logLineLevel, logWindow, nextErrorLine, toLogLineItems } from '../src/utils/taskLogs.ts'

test('counts and filters agree for current states, legacy status and retry loops', () => {
  const tasks = [
    { state: 'failed' }, { state: 'retry_wait', status: 2 }, { state: 'running' },
    { state: 'success' }, { state: 'completed' }, { state: 'cancelled' },
    { state: 'interrupted' }, { state: 'paused' }, { state: 'pending' },
    { status: '0' }, { status: 2 }, { status: '3' },
  ]
  const counts = countTasks(tasks)
  assert.deepEqual(counts, { all: 12, failed: 3, retry_wait: 1, running: 2, success: 2, cancelled: 2, active: 5 })
  for (const { key } of taskFilters) {
    assert.equal(filterTasks(tasks, key).length, counts[key])
    assert.equal(countTasks([])[key], 0)
  }
  assert.deepEqual(filterTasks(tasks, 'failed'), [tasks[0], tasks[6], tasks[10]])
  assert.deepEqual(filterTasks(tasks, 'active'), [tasks[1], tasks[2], tasks[7], tasks[8], tasks[9]])
  assert.deepEqual(filterTasks([{ status: 1 }], 'failed'), [])
  assert.equal(countTasks([{ status: 1 }]).success, 1)
})

test('attempt duration uses seconds and never includes waiting time after a failed attempt', () => {
  assert.equal(formatDuration(0), '0s')
  assert.equal(formatDuration(12.8), '12s')
  assert.equal(formatDuration(83), '1m 23s')
  assert.equal(formatDuration(3723), '1h 2m 3s')
  for (const invalid of [NaN, Infinity, -1]) assert.equal(formatDuration(invalid), '—')
  assert.equal(runDuration({ state: 'running', started: 100, finished: 0 }, 112), '12s')
  assert.equal(runDuration({ state: 'retry_wait', started: 100, finished: 112 }, 400), '12s')
  assert.equal(runDuration({ state: 'retry_wait', started: 100 }, 400), '—')
  assert.equal(runDuration({ started: 200, finished: 100 }, 400), '—')
  assert.equal(runDuration({ started: 0, finished: 100 }, 400), '—')
})

test('attempts are ordered without mutating the response or inventing missing history', () => {
  const runs = [
    { attempt: 2, started: 200, finished: 283, exit_code: 0 },
    { attempt_no: 1, started: 100, finished: 112, exit_code: 1 },
  ]
  for (const detail of [{ runs }, { task_runs: runs }]) {
    assert.deepEqual(taskRuns(detail).map((r) => [r.attempt, runDuration(r, 400), r.exit_code]), [
      [1, '12s', 1], [2, '1m 23s', 0],
    ])
  }
  assert.equal(runs[0].attempt, 2)
  assert.deepEqual(taskRuns({ attempts: 3 }), [])
  assert.deepEqual(taskRuns(null), [])
})

test('log severity identifies issuance errors, rate limits, timeouts and nonzero exits', () => {
  for (const line of [
    'Error creating domain key.', 'operation FAILED', 'acme:error:rateLimited',
    'rate-limited', 'Rate limit exceeded', '429 Too Many Requests', 'HTTP/1.1 429', '请求被限流',
    'connection timeout', 'timed out', '操作超时', '退出码：1', '退出码 -9',
    'exit code: 2', 'exited with code 137', '0 failed, 0 errors, then timeout',
    '退出码 0，退出码 1', '证书签发失败', 'Traceback (most recent call last)',
  ]) assert.equal(logLineLevel(line), 'error', line)
  for (const line of ['[WARN] retrying', 'WARNING: slow DNS propagation', '警告：磁盘空间不足']) {
    assert.equal(logLineLevel(line), 'warn', line)
  }
  for (const line of ['', 'done', '0 failed, 0 errors', '退出码为 0', 'exit code 0', 'process exited with code 0']) {
    assert.equal(logLineLevel(line), 'info', line)
  }
})

test('jump and copy use filtered errors in original order, preserving raw line numbers', () => {
  const lines = Array(700).fill('checking')
  lines[0] = 'WARNING: slow DNS'
  lines[300] = 'Error creating domain key.'
  lines[420] = 'unrelated timeout'
  lines[699] = 'domain rateLimited'
  const items = toLogLineItems(lines.join('\r\n') + '\r\n')
  assert.equal(items.length, 700)
  assert.equal(filterLogItems(items, '', 'warn').length, 4)
  const errors = filterLogItems(items, 'DOMAIN', 'error')
  assert.equal(errors.map((line) => line.text).join('\n'), lines[300] + '\n' + lines[699])
  assert.equal(nextErrorLine(errors, null).rawIndex, 300)
  assert.equal(nextErrorLine(errors, 300).rawIndex, 699)
  assert.equal(nextErrorLine(errors, 699).rawIndex, 300)
  assert.equal(nextErrorLine([], null), undefined)
  assert.deepEqual(filterLogItems(items, 'missing', 'all'), [])
})

test('bounded log rendering keeps the newest lines and can reveal any filtered target', () => {
  const items = toLogLineItems('ok\nerror\n'.repeat(2300))
  const errors = filterLogItems(items, '', 'error')
  assert.equal(logWindow(items, 2000, null).at(-1).rawIndex, 4599)
  for (const index of [1, 2501, 4599]) {
    const visible = logWindow(errors, 2000, index)
    assert.equal(visible.length, 2000)
    assert.ok(visible.some((item) => item.rawIndex === index))
  }
})

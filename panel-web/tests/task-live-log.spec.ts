import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('进行中任务的日志实时刷新，任务结束后停止轮询', async ({ page }) => {
  let detailCalls = 0
  let listSuccessServed = 0
  const state = () => (detailCalls >= 4 ? 'success' : 'running')
  await page.route('https://panel.test/entry/**', async (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname.slice('/entry/'.length)
    if (!path || /^assets\/[\w.-]+$/.test(path)) {
      return route.fulfill({ path: resolve('dist', path || 'index.html') })
    }
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { username: 'admin', role: 'admin' } }
    if (path === 'api/tasks') {
      const s = state()
      if (s === 'success') listSuccessServed++
      data = [
        {
          id: 't1',
          name: '编译安装 OpenResty 1.27.1',
          kind: 'compile',
          state: s,
          state_label: s === 'success' ? '已完成' : '运行中',
          progress: s === 'success' ? 100 : 40,
          created: 1700000000,
          log: '',
        },
      ]
    }
    if (path === 'api/tasks/t1') {
      detailCalls++
      const s = state()
      const lines = ['$ ./configure', 'checking for gcc', 'make -j4', 'install ok'].slice(0, Math.min(detailCalls, 4))
      data = {
        id: 't1',
        name: '编译安装 OpenResty 1.27.1',
        kind: 'compile',
        state: s,
        state_label: s === 'success' ? '已完成' : '运行中',
        progress: s === 'success' ? 100 : 40,
        created: 1700000000,
        log: lines.join('\n') + '\n',
      }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/tasks')
  const card = page.locator('.task-card').first()
  await expect(card).toBeVisible()
  await card.locator('.task-row').click()
  const pre = card.locator('.task-pre')
  await expect(pre).toContainText('$ ./configure')
  await expect(card.getByText('实时刷新中')).toBeVisible()
  // 不点击任何刷新按钮，后续日志自动出现
  await expect(pre).toContainText('checking for gcc', { timeout: 5000 })
  await expect(pre).toContainText('make -j4', { timeout: 5000 })
  await expect(pre).toContainText('install ok', { timeout: 5000 })
  await expect(card.getByText('已完成', { exact: true })).toBeVisible()
  // 等列表轮询拿到完成态并触发最终刷新，再确认轮询已停止
  await expect.poll(() => listSuccessServed, { timeout: 8000 }).toBeGreaterThan(0)
  await page.waitForTimeout(1200)
  const callsAtFinish = detailCalls
  // 等待超过一个列表轮询周期，确认任务结束后不会再触发详情请求
  await page.waitForTimeout(5200)
  expect(detailCalls).toBe(callsAtFinish)
})
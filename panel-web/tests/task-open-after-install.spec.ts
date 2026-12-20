import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('发起安装任务后自动打开任务中心并展开实时日志', async ({ page }) => {
  let installCreated = false
  let detailCalls = 0
  const task = {
    id: '42',
    name: '安装 Redis（apt）',
    kind: 'install',
    state: 'running',
    state_label: '运行中',
    progress: 10,
    created: 1700000000,
  }
  await page.route('https://panel.test/entry/**', async (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname.slice('/entry/'.length)
    if (!path || /^assets\/[\w.-]+$/.test(path)) {
      return route.fulfill({ path: resolve('dist', path || 'index.html') })
    }
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { username: 'admin', role: 'admin' } }
    if (path === 'api/settings') data = { webserver: 'auto', panel_title: '测试面板' }
    if (path === 'api/software') {
      const svc = (installed: boolean, running = false) => ({ installed, running, version: installed ? '1.0' : '' })
      data = {
        openresty: svc(false),
        nginx: svc(false),
        redis: svc(false),
        docker: svc(false),
        nodejs: svc(false),
        tools: [],
      }
    }
    if (path === 'api/software/store') data = { host_arch: 'x86_64', default_source_url: '', sources: [], apps: [] }
    if (path === 'api/software/install') {
      installCreated = true
      data = task
    }
    if (path === 'api/tasks') data = installCreated ? [task] : []
    if (path === 'api/tasks/42') {
      detailCalls++
      data = {
        ...task,
        started: 1700000001,
        log: ['$ apt-get install -y redis-server', 'Reading package lists...', 'Setting up redis-server...', '安装完成\n']
          .slice(0, Math.min(detailCalls + 1, 4))
          .join('\n'),
      }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/software')
  const redisCard = page.locator('.svc-grid .n-card').filter({ hasText: 'Redis' })
  await expect(redisCard).toBeVisible()
  await redisCard.getByRole('button', { name: '安装', exact: true }).click()
  await page.getByRole('button', { name: '开始安装' }).click()

  // 安装任务创建后，任务中心抽屉自动打开，新任务处于「全部」标签并默认展开
  const drawer = page.locator('.n-drawer').filter({ hasText: '任务中心' })
  await expect(drawer).toBeVisible()
  const card = drawer.locator('.task-card').filter({ hasText: '安装 Redis（apt）' })
  await expect(card).toBeVisible()
  await expect(card.locator('.task-detail')).toBeVisible()
  const pre = card.locator('.task-pre')
  await expect(pre).toContainText('$ apt-get install -y redis-server')
  await expect(card.getByText('实时刷新中')).toBeVisible()
  // 无需手动操作，后续日志自动追加
  await expect(pre).toContainText('Reading package lists...', { timeout: 5000 })
  await expect(pre).toContainText('Setting up redis-server...', { timeout: 5000 })
})
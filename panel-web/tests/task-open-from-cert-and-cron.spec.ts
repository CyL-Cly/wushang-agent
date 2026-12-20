import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('站点 SSL 一键申请：预填托管域名、提交后打开任务中心并自动刷新状态', async ({ page }) => {
  let issueCreated = false
  let certListCalls = 0
  let detailCalls = 0
  const task = {
    id: '77',
    name: '申请证书 example.com',
    kind: 'ssl-issue',
    state: 'running',
    state_label: '运行中',
    progress: 5,
    created: 1700000000,
  }
  const account = { id: 1, type: 'aliyun', provider: 'aliyun', provider_name: '阿里云', name: '主账号', status: 'active' }
  const zone = { id: 10, account_id: 1, domain: 'example.com', lost: 0, authoritative: 1, provider: 'aliyun', status: 'active' }
  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (!path || /^assets\/[\w.-]+$/.test(path)) {
      return route.fulfill({ path: resolve('dist', path || 'index.html') })
    }
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { username: 'admin', role: 'admin' } }
    if (path === 'api/settings') data = { webserver: 'auto', panel_title: '测试面板' }
    if (path === 'api/dns/accounts') data = [account]
    if (path === 'api/dns/zones') data = [zone]
    if (path === 'api/certificates/renewal') {
      data = { acme_installed: true, acme_version: '3.0.7', timer_installed: true, cron_installed: false }
    }
    if (path === 'api/certificates/issue') {
      issueCreated = true
      data = { tasks: [task] }
    }
    if (path === 'api/certificates') {
      certListCalls++
      data = issueCreated
        ? [
            {
              id: 9,
              domain: 'example.com',
              covers: 'example.com, *.example.com',
              status: certListCalls <= 2 ? 'issuing' : 'issued',
              provider: 'aliyun',
              provider_name: '阿里云',
              account_name: '主账号',
              auto_renew: true,
              expires: 1800000000,
            },
          ]
        : []
    }
    if (path === 'api/tasks') data = issueCreated ? [task] : []
    if (path === 'api/tasks/77') {
      detailCalls++
      data = {
        ...task,
        started: 1700000001,
        log: ['$ acme.sh --issue -d example.com', '验证 DNS 记录...', '证书已签发\n']
          .slice(0, Math.min(detailCalls + 1, 3))
          .join('\n'),
      }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  // 从站点 SSL 页签带 www 子域名跳转过来：应归到主域名并选中对应 DNS 账号
  await page.goto('https://panel.test/entry/#/ssl/certificates?issue=www.example.com')
  const modal = page.locator('.n-modal').filter({ hasText: '申请证书（DNS-01）' })
  await expect(modal).toBeVisible()
  await expect(modal.getByText('主账号（阿里云）')).toBeVisible()
  await expect(modal.getByText('example.com', { exact: true })).toBeVisible()

  await modal.getByRole('button', { name: '开始申请' }).click()

  // 签发任务创建后自动打开任务中心并展开实时日志
  const drawer = page.locator('.n-drawer').filter({ hasText: '任务中心' })
  await expect(drawer).toBeVisible()
  const card = drawer.locator('.task-card').filter({ hasText: '申请证书 example.com' })
  await expect(card).toBeVisible()
  await expect(card.locator('.task-detail')).toBeVisible()
  await expect(card.locator('.task-pre')).toContainText('$ acme.sh --issue -d example.com')

  // 列表处于「签发中」时自动轮询，签发完成后无需手动刷新即可看到「已签发」
  const table = page.locator('.n-data-table').first()
  await expect(table.getByText('签发中')).toBeVisible()
  await expect(table.getByText('已签发')).toBeVisible({ timeout: 8000 })
})

test('计划任务「执行」后自动打开任务中心并展示实时日志', async ({ page }) => {
  let detailCalls = 0
  const job = {
    id: 5,
    name: '每日备份',
    expr: '0 3 * * *',
    command: 'echo smoke-cron-ok',
    enabled: true,
    remark: '',
    last_run: 0,
    last_status: '',
    created: 1700000000,
  }
  const task = {
    id: '88',
    name: '计划任务：每日备份',
    kind: 'cron',
    state: 'running',
    state_label: '运行中',
    progress: 0,
    created: 1700000000,
  }
  let runCalled = false
  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (!path || /^assets\/[\w.-]+$/.test(path)) {
      return route.fulfill({ path: resolve('dist', path || 'index.html') })
    }
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { username: 'admin', role: 'admin' } }
    if (path === 'api/settings') data = { webserver: 'auto', panel_title: '测试面板' }
    if (path === 'api/cron') data = [job]
    if (path === 'api/cron/5/run') {
      runCalled = true
      data = task
    }
    if (path === 'api/tasks') data = runCalled ? [task] : []
    if (path === 'api/tasks/88') {
      detailCalls++
      data = { ...task, started: 1700000001, log: ['$ echo smoke-cron-ok', 'smoke-cron-ok', 'process exited with code 0\n'].slice(0, Math.min(detailCalls + 1, 3)).join('\n') }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/cron')
  const row = page.locator('.n-data-table-tr').filter({ hasText: '每日备份' })
  await expect(row).toBeVisible()
  await row.getByRole('button', { name: '执行' }).click()

  const drawer = page.locator('.n-drawer').filter({ hasText: '任务中心' })
  await expect(drawer).toBeVisible()
  const card = drawer.locator('.task-card').filter({ hasText: '计划任务：每日备份' })
  await expect(card).toBeVisible()
  await expect(card.locator('.task-detail')).toBeVisible()
  const pre = card.locator('.task-pre')
  await expect(pre).toContainText('$ echo smoke-cron-ok')
  await expect(pre).toContainText('smoke-cron-ok', { timeout: 5000 })
})
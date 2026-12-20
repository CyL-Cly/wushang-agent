import { expect, test, type Page, type Request } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

async function serve(page: Page, api: (path: string, request: Request) => unknown) {
  await page.route('https://panel.test/entry/**', async (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname.slice('/entry/'.length)
    if (!path || /^assets\/[\w.-]+$/.test(path)) {
      return route.fulfill({ path: resolve('dist', path || 'index.html') })
    }
    const data = path === 'api/auth/status'
      ? { logged_in: true, user: { username: 'admin', role: 'admin' } }
      : api(path, request) ?? {}
    await route.fulfill({ json: { ok: true, data } })
  })
}

test('Docker 安装入口定位商店，确认后跟踪安装，成功提示可打开日志并返回管理页', async ({ page }) => {
  const task = { id: '72', kind: 'install', lock_key: 'software:docker', name: '安装 Docker（apt）', state: 'running' }
  const installs: unknown[] = []
  await serve(page, (path, request) => {
    const docker = { installed: task.state === 'success', running: task.state === 'success' }
    if (path === 'api/docker') return docker
    if (path.startsWith('api/docker/')) return []
    if (path === 'api/software') return { docker, redis: { installed: false }, tools: [] }
    if (path === 'api/software/install') {
      installs.push(request.postDataJSON())
      return task
    }
    if (path === 'api/tasks') return installs.length ? [task] : []
    if (path === 'api/tasks/72') return { ...task, log: 'docker install log' }
  })
  await page.goto('https://panel.test/entry/#/docker')
  await page.getByRole('link', { name: '去安装 Docker' }).click()
  await expect(page.locator('.svc-card')).toHaveCount(1)
  const software = page.locator('.svc-card').filter({ hasText: 'Docker' })
  await software.getByRole('button', { name: '安装', exact: true }).click()
  expect(installs).toEqual([])
  await page.getByRole('button', { name: '开始安装' }).click()
  await expect(page.locator('.task-detail')).toContainText('docker install log')
  expect(installs).toEqual([{ id: 'docker' }])
  await page.keyboard.press('Escape')
  await expect(page.locator('.n-drawer')).not.toBeVisible()
  task.state = 'success'
  await expect(page.locator('.task-toast')).toContainText('安装 Docker', { timeout: 8000 })
  await expect(software.getByRole('button', { name: '管理' })).toBeVisible()
  await page.getByRole('button', { name: '查看任务' }).click()
  await expect(page.locator('.task-detail')).toContainText('docker install log')
  await page.getByRole('link', { name: '管理 Docker' }).click()
  await expect(page.getByRole('button', { name: '创建容器' })).toBeVisible()
  await expect(page.locator('.n-drawer')).not.toBeVisible()
})

test('首页 Docker 卡片缺少软件时直达商店，运行时显示真实容器数', async ({ page }) => {
  let installed = false
  await serve(page, (path) => {
    if (path === 'api/docker') return installed
      ? { installed, running: true, info: { running: 3, containers: 7 } }
      : { installed }
    if (path === 'api/software') return { docker: { installed } }
    if (path === 'api/overview') return { host: {}, cpu: {}, mem: {}, disks: [], counts: {}, net: {}, io: {} }
  })
  await page.goto('https://panel.test/entry/#/')
  const card = page.locator('.ov-card').filter({ hasText: 'Docker 容器' })
  await card.getByText('未安装 · 去安装').click()
  await expect(page).toHaveURL(/#\/software\?app=docker$/)
  installed = true
  await page.goBack()
  await expect(card).toContainText('3/7')
  await expect(card).toHaveAttribute('href', '#/docker')
})

test('Docker 未运行时指向启动入口，不请求容器列表', async ({ page }) => {
  const calls: string[] = []
  await serve(page, (path) => {
    calls.push(path)
    if (path === 'api/docker') return { installed: true, running: false }
    if (path === 'api/software') return { docker: { installed: true, running: false } }
  })
  await page.goto('https://panel.test/entry/#/docker')
  await page.getByRole('link', { name: '去启动服务' }).click()
  await expect(page.locator('.svc-card').getByRole('button', { name: '启动', exact: true })).toBeVisible()
  expect(calls).not.toContain('api/docker/containers')
})

test('历史任务和失败不弹成功通知，短任务成功只提示一次，10 秒后消失', async ({ page }) => {
  const tasks = [{ id: 'old', name: '历史任务', status: 1 }, { id: 'other', name: '其他任务', status: 0 }]
  await serve(page, (path) => path === 'api/tasks' ? { tasks } : {})
  await page.goto('https://panel.test/entry/#/tasks')
  await expect(page.locator('.task-card')).toHaveCount(2)
  const toast = page.locator('.task-toast')
  await expect(toast).toHaveCount(0)
  tasks[1].status = 2
  tasks.push({ id: 'short', name: '快速同步', status: 1 })
  await page.locator('.task-tools button').click()
  await expect(toast).toHaveText('任务成功 · 快速同步查看任务')
  await page.locator('.task-tools button').click()
  await page.waitForTimeout(9300)
  await expect(toast).toHaveCount(1)
  await expect(toast).toHaveCount(0, { timeout: 2000 })
})

test('DNS 账号、域名、解析记录和证书之间的链接保留选中项', async ({ page }) => {
  const queries: string[] = []
  await serve(page, (path, request) => {
    const url = new URL(request.url())
    queries.push(path + url.search)
    if (path === 'api/dns/accounts') return [{ id: 1, name: '默认' }, { id: 7, name: '生产账号' }]
    if (path === 'api/dns/zones') return [
      { id: 10, account_id: 1, domain: 'first.example', authoritative: true },
      { id: 42, account_id: 7, domain: 'second.example', authoritative: true, cert_status: 'issued' },
    ].filter((z) => !url.search || z.account_id === Number(url.searchParams.get('account_id')))
    if (path === 'api/dns/records') return { zone: {}, records: [] }
    if (path === 'api/dns/providers' || path === 'api/certificates') return []
  })
  await page.goto('https://panel.test/entry/#/domains/accounts')
  await page.getByRole('link', { name: '生产账号' }).click()
  await page.getByRole('link', { name: 'second.example' }).click()
  expect(queries).toContain('api/dns/zones?account_id=7')
  await expect.poll(() => queries).toContain('api/dns/records?zone_id=42')
  await page.goBack()
  await page.getByRole('link', { name: '已签发' }).click()
  await expect(page.getByPlaceholder('搜索域名')).toHaveValue('second.example')
  await expect.poll(() => queries).toContain('api/certificates?q=second.example')
})

test('安全中心直接定位缺少的系统工具', async ({ page }) => {
  await serve(page, (path) => {
    if (path === 'api/security/overview') return { firewall_installed: false }
    if (path === 'api/security/fail2ban') return { installed: false }
    if (path === 'api/software') return { tools: [
      { id: 'ufw', name: 'UFW', installed: false },
      { id: 'fail2ban', name: 'Fail2ban', installed: false },
    ] }
  })
  await page.goto('https://panel.test/entry/#/security')
  await page.getByRole('link', { name: '去安装 Fail2Ban' }).click()
  await expect(page.locator('tbody tr')).toHaveCount(1)
  await expect(page.locator('tbody tr')).toContainText('Fail2ban')
  await expect(page.locator('tbody').getByRole('button', { name: '安装' })).toBeVisible()
})

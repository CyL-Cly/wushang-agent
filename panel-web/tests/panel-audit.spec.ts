import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('只读账号只请求监控数据，禁止跳转到管理页面', async ({ page }) => {
  const calls = new Set<string>()
  await page.route('https://panel.test/entry/**', async route => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (!path || path.startsWith('assets/')) return route.fulfill({ path: resolve('dist', path || 'index.html') })
    calls.add(path)
    const data = path === 'api/auth/status'
      ? { logged_in: true, user: { name: 'viewer', role: 'readonly' } }
      : path === 'api/monitor/history' ? [] : {}
    await route.fulfill({ json: { ok: true, data } })
  })
  await page.goto('https://panel.test/entry/#/accounts')
  await expect(page.getByText('只读用户').first()).toBeVisible()
  await expect(page.getByText('账号管理')).toHaveCount(0)
  await expect.poll(() => calls.has('api/overview')).toBeTruthy()
  await page.goto('https://panel.test/entry/#/monitor')
  await expect.poll(() => calls.has('api/monitor/network')).toBeTruthy()
  await expect(page.getByText('刷新进程')).toHaveCount(0)
  const allowed = ['api/auth/status', 'api/overview', 'api/monitor/history', 'api/monitor/network', 'api/monitor/presence']
  expect([...calls].filter(path => !allowed.includes(path))).toEqual([])
})

for (const uninstall of [false, true]) {
  test('商店确认脚本与摘要后提交' + (uninstall ? '卸载' : '安装'), async ({ page }) => {
    const app = {
      id: 'demo', name: 'Demo', version: '2', source_id: 7, source_url: 'https://example.org/apps.json',
      install_command: 'echo install', uninstall_command: 'echo remove', install_sha256: 'a'.repeat(64),
      uninstall_sha256: 'b'.repeat(64), installed: uninstall, arch_supported: true, trusted: true,
    }
    const requests: unknown[] = []
    const action = uninstall ? '卸载' : '安装'
    await page.route('https://panel.test/entry/**', async route => {
      const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
      if (!path || path.startsWith('assets/')) return route.fulfill({ path: resolve('dist', path || 'index.html') })
      let data: unknown = {}
      if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
      if (path === 'api/tasks') data = []
      if (path === 'api/software/store') data = { sources: [], apps: [app], host_arch: 'amd64' }
      if (path === 'api/software/store/review' || path === 'api/software/store/' + (uninstall ? 'uninstall' : 'install')) requests.push(route.request().postDataJSON())
      await route.fulfill({ json: { ok: true, data } })
    })
    await page.goto('https://panel.test/entry/#/software')
    await page.locator('.store-card').getByRole('button', { name: action, exact: true }).click()
    await expect(page.getByText(uninstall ? app.uninstall_command : app.install_command)).toBeVisible()
    const sha256 = uninstall ? app.uninstall_sha256 : app.install_sha256
    await expect(page.getByText('SHA-256 ' + sha256)).toBeVisible()
    expect(requests).toHaveLength(0)
    await page.getByRole('button', { name: '确认并开始' + action }).click()
    await expect.poll(() => requests).toEqual([{ id: 'demo', source_id: 7, sha256 }])
  })
}

for (const action of ['安装', '更新', '卸载']) {
  test(`无可信公钥的应用可以浏览，${action}必须等待 5 秒并确认风险`, async ({ page }) => {
    const uninstall = action === '卸载'
    const app = {
      id: 'demo', name: 'Demo', version: '2', source_id: 7, source_url: 'https://example.org/apps.json',
      install_command: 'echo install', uninstall_command: 'echo remove', install_sha256: 'a'.repeat(64),
      uninstall_sha256: 'b'.repeat(64), installed: action !== '安装', update_available: action === '更新',
      arch_supported: true, trusted: false,
    }
    const source = { id: 7, name: '测试源', enabled: true, trusted: false, last_error: '' }
    const sha256 = uninstall ? app.uninstall_sha256 : app.install_sha256
    const reviews: unknown[] = []
    const submissions: unknown[] = []
    await page.route('https://panel.test/entry/**', async route => {
      const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
      if (!path || path.startsWith('assets/')) return route.fulfill({ path: resolve('dist', path || 'index.html') })
      let data: unknown = {}
      if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
      if (path === 'api/tasks') data = []
      if (path === 'api/software/store') data = { sources: [source], apps: [app], host_arch: 'amd64' }
      if (path === 'api/software/store/review') {
        reviews.push(route.request().postDataJSON())
        data = { token: 'review-' + reviews.length }
      }
      if (path === 'api/software/store/install' || path === 'api/software/store/uninstall') {
        submissions.push({ path, ...route.request().postDataJSON() })
      }
      await route.fulfill({ json: { ok: true, data } })
    })
    await page.goto('https://panel.test/entry/#/software')
    await expect(page.getByText('来源未验证', { exact: true })).toBeVisible()
    await expect(page.getByText(/测试源 未配置可信公钥/)).toBeVisible()
    const open = page.locator('.store-card').getByRole('button', { name: action, exact: true })
    const confirm = page.getByRole('button', { name: new RegExp('我已了解风险，继续' + action) })
    await open.click()
    await expect(page.getByText('来源未验证，执行有风险')).toBeVisible()
    await expect(confirm).toBeDisabled()
    await expect(confirm).toContainText('5 秒')
    await expect.poll(() => reviews).toEqual([{
      id: app.id, source_id: 7, source_url: app.source_url, action: uninstall ? 'uninstall' : 'install', sha256,
    }])
    if (action === '安装') {
      await expect(confirm).toContainText('4 秒')
      await page.getByRole('button', { name: '取消', exact: true }).click()
      await expect(confirm).toHaveCount(0)
      await open.click()
      await expect(confirm).toContainText('5 秒')
      await expect.poll(() => reviews.length).toBe(2)
    }
    await expect(confirm).toContainText('1 秒', { timeout: 6000 })
    await expect(confirm).toBeDisabled()
    await expect(confirm).toBeEnabled()
    expect(submissions).toHaveLength(0)
    await confirm.click()
    await expect.poll(() => submissions).toEqual([{
      path: 'api/software/store/' + (uninstall ? 'uninstall' : 'install'),
      id: app.id, source_id: 7, sha256, risk_token: 'review-' + reviews.length,
    }])
  })
}

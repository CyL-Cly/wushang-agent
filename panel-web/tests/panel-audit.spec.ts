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
      uninstall_sha256: 'b'.repeat(64), installed: uninstall, arch_supported: true,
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
      if (path === 'api/software/store/' + (uninstall ? 'uninstall' : 'install')) requests.push(route.request().postDataJSON())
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

import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('ZeroSSL 使用域名默认邮箱，切换后取消测试签发', async ({ page }) => {
  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (!path || path.startsWith('assets/')) return route.fulfill({ path: resolve('dist', path || 'index.html') })
    const responses: Record<string, unknown> = {
      'api/auth/status': { logged_in: true, user: { username: 'admin', role: 'admin' } },
      'api/dns/accounts': [{ id: 1, name: '主账号', provider_name: '阿里云' }],
      'api/dns/zones': [{ account_id: 1, domain: 'example.org', authoritative: true }],
      'api/certificates': [],
      'api/certificates/issue': { tasks: [] },
      'api/tasks': [],
    }
    await route.fulfill({ json: { ok: true, data: responses[path] ?? {} } })
  })
  await page.goto('https://panel.test/entry/#/ssl/certificates?issue=www.example.org')
  const modal = page.locator('.n-modal').filter({ hasText: 'DNS-01' })
  await expect(modal.getByPlaceholder('admin@example.org')).toBeVisible()
  const staging = modal.locator('.n-form-item').filter({ hasText: '测试环境' })
  await staging.getByRole('switch').click()
  await modal.locator('.n-select').filter({ hasText: "Let's Encrypt" }).click()
  await page.getByText('ZeroSSL', { exact: true }).click()
  await expect(staging).toBeHidden()
  const request = page.waitForRequest('**/api/certificates/issue')
  await modal.getByRole('button', { name: '开始申请' }).click()
  expect((await request).postDataJSON()).toMatchObject({
    ca: 'zerossl', domains: ['example.org'], email: '', staging: false, force: false,
  })
})

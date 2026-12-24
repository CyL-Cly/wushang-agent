import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('SSH PQ-only to hybrid requires password and unverified policy is visible', async ({ page }) => {
  const writes: Record<string, unknown>[] = []
  const policy = {
    web: 'hybrid', ssh: 'pq', store: 'pq',
    capabilities: { tls_hybrid_group: true, ssh_pq_kex: true, ml_dsa: true },
    web_server: { installed: true, pq_groups: true },
    panel_listener_policy_applied: true, panel_listener_effective: 'hybrid',
    ssh_policy_applied: true, ssh_effective_kex: 'mlkem768x25519-sha256',
  }
  await page.route('https://panel.test/entry/**', async (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname.slice('/entry/'.length)
    if (!path || path.startsWith('assets/')) {
      return route.fulfill({ path: resolve(process.env.PANEL_TEST_DIST || 'dist', path || 'index.html') })
    }
    if (path === 'api/auth/status') {
      return route.fulfill({ json: { ok: true, data: { logged_in: true, user: { username: 'admin', role: 'admin' } } } })
    }
    if (path === 'api/security/crypto') {
      if (request.method() === 'POST') {
        writes.push(request.postDataJSON())
        return route.fulfill({ json: { ok: true, data: { ...policy, ssh: 'hybrid', ssh_policy_applied: false } } })
      }
      return route.fulfill({ json: { ok: true, data: policy } })
    }
    return route.fulfill({ json: { ok: true, data: {} } })
  })
  await page.goto('https://panel.test/entry/#/security?tab=crypto')
  const ssh = page.locator('.n-form-item').filter({ hasText: '\u0053\u0053\u0048 \u5bc6\u94a5\u4ea4\u6362' })
  await ssh.locator('.n-base-selection').click()
  await page.getByText('\u6df7\u5408\uff1a\u540e\u91cf\u5b50\u4f18\u5148 + \u7ecf\u5178\u517c\u5bb9\uff08\u9700\u5bc6\u7801\u9a8c\u8bc1\uff09', { exact: true }).click()
  const password = page.getByPlaceholder('\u964d\u7ea7\u52a0\u5bc6\u7b56\u7565\u9700\u8981\u9a8c\u8bc1\u5f53\u524d\u7ba1\u7406\u5458\u5bc6\u7801')
  await expect(password).toBeVisible()
  await page.getByRole('button', { name: '\u4fdd\u5b58\u52a0\u5bc6\u7b56\u7565' }).click()
  expect(writes).toHaveLength(0)
  await password.fill('isolated-test-password')
  await page.getByRole('button', { name: '\u4fdd\u5b58\u52a0\u5bc6\u7b56\u7565' }).click()
  await expect.poll(() => writes.length).toBe(1)
  expect(writes[0]).toEqual({ ssh: 'hybrid', password: 'isolated-test-password' })
  await expect(page.getByText(/SSH \u7b56\u7565\u5c1a\u672a\u9a8c\u8bc1\u751f\u6548/)).toBeVisible()
})

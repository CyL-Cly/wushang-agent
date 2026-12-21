import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('Google Trust Services：CA 设置与签发请求', async ({ page }) => {
  let savedCa: Record<string, any> | null = null
  let renewalState = {
    acme_installed: true,
    acme_version: '3.1.0',
    timer_installed: true,
    cron_installed: false,
    default_ca: 'letsencrypt',
    email: '',
    google_registered: false,
    google_eab_configured: false,
    google_eab_kid: '',
    google_eab_hmac_set: false,
  }

  await page.route('https://panel.test/entry/**', async (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname.slice('/entry/'.length)
    if (!path || path.startsWith('assets/')) return route.fulfill({ path: resolve('dist', path || 'index.html') })

    if (path === 'api/certificates/ca' && req.method() === 'POST') {
      savedCa = req.postDataJSON()
      renewalState = {
        ...renewalState,
        default_ca: savedCa?.default_ca ?? renewalState.default_ca,
        email: savedCa?.email ?? renewalState.email,
        google_registered: true,
        google_eab_configured: true,
        google_eab_kid: 'test****5678',
        google_eab_hmac_set: true,
      }
      return route.fulfill({ json: { ok: true, data: renewalState } })
    }

    const responses: Record<string, unknown> = {
      'api/auth/status': { logged_in: true, user: { username: 'admin', role: 'admin' } },
      'api/dns/accounts': [{ id: 1, name: '主账号', provider_name: 'Cloudflare' }],
      'api/dns/zones': [{ id: 10, account_id: 1, domain: 'example.org', lost: 0, authoritative: 1 }],
      'api/dns/renewal': renewalState,
      'api/certificates/ca': renewalState,
      'api/certificates': [],
      'api/certificates/issue': { tasks: [] },
      'api/tasks': [],
    }
    await route.fulfill({ json: { ok: true, data: responses[path] ?? {} } })
  })

  await page.goto('https://panel.test/entry/#/ssl/certificates')
  await page.getByRole('button', { name: 'CA 设置' }).click()
  const caModal = page.locator('.n-modal').filter({ hasText: 'CA 设置（ACME）' })
  await expect(caModal).toBeVisible()

  await caModal.locator('.n-select').click()
  await page.locator('.n-base-select-option').filter({ hasText: 'Google Trust Services' }).click()
  await caModal.getByPlaceholder('填入 keyId（留空保持现有配置）').fill('testkid12345678')
  await caModal.getByPlaceholder('填入 b64MacKey（加密保存，留空保持现有配置）').fill('testhmacsecret12345678')
  await caModal.getByRole('button', { name: '保存' }).click()

  await expect.poll(() => savedCa).toMatchObject({
    default_ca: 'google',
    google_eab_kid: 'testkid12345678',
    google_eab_hmac: 'testhmacsecret12345678',
    register_google: true,
  })
  await expect(page.locator('.renew-bar')).toContainText('默认 CA：Google Trust Services')
  await expect(page.locator('.renew-bar')).toContainText('Google Trust Services：已注册')

  await page.getByRole('button', { name: '申请证书' }).click()
  const issueModal = page.locator('.n-modal').filter({ hasText: '申请证书（DNS-01）' })
  await expect(issueModal).toBeVisible()
  await expect(issueModal.locator('.n-form-item').filter({ hasText: '测试环境' })).toBeHidden()
  await issueModal.locator('.n-form-item').filter({ hasText: '域名' }).locator('.n-select').click()
  await page.locator('.n-base-select-option').filter({ hasText: 'example.org' }).click()
  await issueModal.locator('.n-card-header__main').click()

  const issueReq = page.waitForRequest('**/api/certificates/issue')
  await issueModal.getByRole('button', { name: '开始申请' }).click()
  expect((await issueReq).postDataJSON()).toMatchObject({
    ca: 'google',
    domains: ['example.org'],
    staging: false,
  })
})

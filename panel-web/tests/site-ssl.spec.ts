import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('部署已有证书后同步更新站点详情、列表和 HTTPS 数量', async ({ page }) => {
  const site = {
    id: 7, name: 'blog.test', type: 'static', domains: ['blog.test'], enabled: true,
    root: '/www/wwwroot/blog.test', ssl: false, ssl_mode: '', force_https: false,
  }
  const cert = { id: 2, domain: 'blog.test', covers: 'blog.test + *.blog.test', status: 'issued' }
  const deployments: unknown[] = []
  await page.route('https://panel.test/entry/**', async (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname.slice('/entry/'.length)
    if (!path || /^assets\/[\w.-]+$/.test(path)) {
      return route.fulfill({ path: resolve(process.env.PANEL_TEST_DIST || 'dist', path || 'index.html') })
    }
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { username: 'admin', role: 'admin' } }
    if (path === 'api/webserver') data = { installed: true }
    if (path === 'api/sites') data = [site]
    if (path === 'api/sites/7') data = site
    if (path === 'api/certificates') data = [cert]
    if (path === 'api/certificates/2/deploy' && req.method() === 'POST') {
      deployments.push(req.postDataJSON())
      site.ssl = true
      site.ssl_mode = 'dns'
    }
    if (path === 'api/sites/7/ssl') {
      data = {
        ssl: site.ssl, ssl_mode: site.ssl_mode, force_https: false,
        cert: site.ssl ? { subject: 'CN=blog.test', days_left: 80 } : {},
      }
    }
    return route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/sites')
  await page.getByText('未部署 SSL', { exact: true }).click()
  const drawer = page.locator('.n-drawer')
  await drawer.locator('.n-base-selection').filter({ hasText: '选择证书' }).click()
  await page.getByText('blog.test（blog.test + *.blog.test）', { exact: true }).click()
  await drawer.getByRole('button', { name: '部署证书' }).click()
  await expect(drawer.getByText(/CN=blog.test/)).toBeVisible()
  expect(deployments).toEqual([{ site_id: 7 }])
  await expect(drawer.getByRole('link', { name: '访问站点' })).toHaveAttribute('href', 'https://blog.test')
  await page.keyboard.press('Escape')
  await expect(page.getByText('已开 HTTPS (1)', { exact: true })).toBeVisible()
  await expect(page.getByText('托管证书', { exact: true })).toBeVisible()
  await expect(page.getByText('剩 80 天', { exact: true })).toBeVisible()
  await expect(page.locator('.site-ext-link')).toHaveAttribute('href', 'https://blog.test')
})

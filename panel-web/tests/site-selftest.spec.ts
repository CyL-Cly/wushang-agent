import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

// Run after npm run build. Serve the built panel at a simulated security entry.
test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('实测建站按分步结果展示，保留资源时给出访问地址', async ({ page }) => {
  const bodies: Record<string, unknown>[] = []
  await page.route('https://panel.test/entry/**', async (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname.slice('/entry/'.length)
    if (!path || /^assets\/[\w.-]+$/.test(path)) {
      return route.fulfill({ path: resolve('dist', path || 'index.html') })
    }
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { username: 'admin', role: 'admin' } }
    if (path === 'api/webserver') data = { installed: true }
    if (path === 'api/sites') data = []
    if (path === 'api/sites/dns-ip') data = { ip: '203.0.113.10' }
    if (path === 'api/dns/zones')
      data = [
        {
          id: 7,
          account_id: 1,
          account_name: 'Cloudflare 实测',
          domain: 'example.com',
          provider: 'cloudflare',
          status: 'active',
          authoritative: true,
          auto_issue: false,
          lost: false,
          synced_at: 0,
          name_servers: '',
          record_count: 0,
        },
      ]
    if (path === 'api/sites/selftest') {
      bodies.push(request.postDataJSON())
      const json = request.postDataJSON()
      const domain = `${json.prefix}.example.com`
      data = {
        ok: true,
        domain,
        ip: '203.0.113.10',
        record_type: 'A',
        keep: true,
        kept: true,
        url: `http://${domain}/`,
        site_id: 3,
        site_name: domain,
        duration_ms: 3210,
        steps: [
          { id: 'domain', title: '域名与托管区域', ok: true, detail: `${domain} 属于托管域名 example.com（cloudflare）`, duration_ms: 5 },
          { id: 'web', title: 'Web 服务器', ok: true, detail: 'OpenResty 运行中（PID 42）', duration_ms: 3 },
          { id: 'dns', title: '创建 DNS 解析', ok: true, detail: `已创建 A 记录 ${domain} → 203.0.113.10`, duration_ms: 120 },
          { id: 'http_public', title: '公网 HTTP 校验', ok: true, detail: '通过公网访问返回 200，页面包含「建站实测成功」', duration_ms: 800 },
        ],
      }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/sites')
  await page.getByRole('button', { name: '实测建站' }).click()
  const modal = page.locator('.n-modal')
  await expect(modal.getByLabel('测试域名')).toHaveValue(/^wstest-[0-9a-f]{6}\.example\.com$/)
  await expect(modal.getByLabel('解析目标 IP')).toHaveValue('203.0.113.10')
  await modal.getByRole('switch', { name: '保留测试资源' }).click()
  await modal.getByRole('button', { name: '开始实测' }).click()

  await expect(modal.getByText('实测通过')).toBeVisible()
  await expect(modal.getByText('属于托管域名 example.com（cloudflare）')).toBeVisible()
  await expect(modal.getByText('OpenResty 运行中（PID 42）')).toBeVisible()
  const link = modal.getByRole('link')
  await expect(link).toHaveAttribute('href', /^http:\/\/wstest-[0-9a-f]{6}\.example\.com\/$/)
  expect(bodies).toHaveLength(1)
  expect(bodies[0]).toMatchObject({ zone_id: 7, ip: '203.0.113.10', keep: true, verify_public: true })
  expect(String(bodies[0].prefix)).toMatch(/^wstest-[0-9a-f]{6}$/)
})
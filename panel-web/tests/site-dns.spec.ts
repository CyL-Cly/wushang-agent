import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

// Run after npm run build. Serve the built panel at a simulated security entry.
test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('新建站点可预览本机公网地址，探测失败后可重试或手动指定', async ({ page }) => {
  const requests: string[] = []
  const sites: Record<string, unknown>[] = []
  await page.route('https://panel.test/entry/**', async (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname.slice('/entry/'.length)
    if (!path || /^assets\/[\w.-]+$/.test(path)) {
      return route.fulfill({ path: resolve('dist', path || 'index.html') })
    }
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { username: 'admin', role: 'admin' } }
    if (path === 'api/webserver') data = { installed: true }
    if (path === 'api/sites/dns-ip') {
      const { source } = request.postDataJSON()
      requests.push(source)
      if (requests.length === 2) return route.fulfill({ status: 502, json: { ok: false, error: '公网 IPv6 地址检测失败' } })
      data = { ip: source === 'public4' ? '203.0.113.10' : '2001:db8::10' }
    }
    if (path === 'api/sites') {
      data = []
      if (request.method() === 'POST') {
        sites.push(request.postDataJSON())
        data = { dns: { count: 1, existing: [], errors: ['other.test 未托管'] } }
      }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/sites')
  const open = page.getByRole('button', { name: '新建站点' })
  const submit = page.getByRole('button', { name: '创建', exact: true })
  await open.click()
  await page.locator('textarea').first().fill('example.com:8080\nother.test')
  expect(requests).toEqual([])
  await page.getByRole('switch').click()
  const address = page.locator('input[readonly]').last()
  await expect(address).toHaveValue('203.0.113.10')
  await page.getByText('本机 IPv6', { exact: true }).click()
  await expect(page.getByText('公网 IPv6 地址检测失败')).toBeVisible()
  await expect(submit).toBeDisabled()
  await page.getByText('重新探测').click()
  await expect(address).toHaveValue('2001:db8::10')
  await submit.click()
  await expect(page.getByText('other.test 未托管')).toBeVisible()
  expect(sites[0]).toMatchObject({ domains: ['example.com:8080', 'other.test'], create_dns: true, dns_ip: '2001:db8::10' })
  await open.click()
  await page.locator('textarea').first().fill('manual.test')
  await page.getByRole('switch').click()
  await page.getByText('手动填写', { exact: true }).click()
  await page.getByPlaceholder('输入 IPv4 或 IPv6 地址').fill('192.0.2.10')
  await submit.click()
  await expect.poll(() => sites.length).toBe(2)
  expect(sites[1]).toMatchObject({ create_dns: true, dns_ip: '192.0.2.10' })
  expect(requests).toEqual(['public4', 'public6', 'public6', 'public4'])
})

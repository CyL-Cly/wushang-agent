import { expect, test, type Route } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

function serveDist(route: Route, path: string): boolean {
  if (!path || /^assets\/[\w.-]+$/.test(path)) {
    void route.fulfill({ path: resolve('dist', path || 'index.html') })
    return true
  }
  return false
}

test('Cloudflare 解析编辑：Auto TTL 显示自动、禁用不支持字段并在保存时省略', async ({ page }) => {
  let savedBody: Record<string, any> | null = null
  await page.route('https://panel.test/entry/**', async (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/dns/zones') {
      data = [{ id: 1, account_id: 1, account_name: 'Cloudflare', domain: 'aaap.pw', provider: 'cloudflare', authoritative: true, lost: false, supports_records: true }]
    }
    if (path === 'api/dns/records' && req.method() === 'GET') {
      data = {
        zone: { id: 1, domain: 'aaap.pw', provider: 'cloudflare', supports_records: true, unsupported_fields: ['line', 'weight'] },
        records: [{ record_id: 'r1', type: 'A', name: 'www.aaap.pw', value: '1.2.3.4', ttl: 1, priority: 0, line: '', weight: 0, proxied: 1, values: ['1.2.3.4'] }],
      }
    }
    if (path === 'api/dns/records/r1' && req.method() === 'POST') {
      savedBody = req.postDataJSON()
      data = { record: savedBody, conflicts: [] }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/domains/records?zone=1')
  await expect(page.getByText('www.aaap.pw')).toBeVisible()
  await expect(page.getByRole('cell', { name: '自动' })).toBeVisible()

  await page.getByRole('button', { name: '编辑' }).click()
  const modal = page.locator('.n-modal').filter({ hasText: '修改解析记录' })
  await expect(modal).toBeVisible()
  await expect(modal.locator('.n-form-item').filter({ hasText: '线路' }).locator('input')).toBeDisabled()
  await expect(modal.locator('.n-form-item').filter({ hasText: '权重' }).locator('input')).toBeDisabled()
  const ttlInput = modal.locator('.n-form-item').filter({ hasText: 'TTL' }).locator('input')
  await expect(ttlInput).toHaveValue('1')
  await expect(ttlInput).toBeDisabled()

  await modal.getByRole('button', { name: '保存' }).click()
  await expect.poll(() => savedBody).not.toBeNull()
  expect(savedBody).toMatchObject({ record_id: 'r1', old_value: '1.2.3.4', ttl: 1, proxied: true })
  expect(savedBody).not.toHaveProperty('line')
  expect(savedBody).not.toHaveProperty('weight')

  // Switching to TXT hides Cloudflare proxy switch.
  await page.getByRole('button', { name: '编辑' }).click()
  await modal.locator('.n-form-item').filter({ hasText: '类型' }).locator('.n-base-selection').click()
  await page.locator('.n-base-select-option').filter({ hasText: /^TXT$/ }).click()
  await expect(modal.locator('.n-form-item').filter({ hasText: 'Cloudflare 代理' })).toHaveCount(0)
})

test('腾讯云解析编辑：线路与权重可填写并提交', async ({ page }) => {
  let savedBody: Record<string, any> | null = null
  await page.route('https://panel.test/entry/**', async (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/dns/zones') {
      data = [{ id: 2, account_id: 2, account_name: '腾讯云', domain: 'tc.example', provider: 'tencentcloud', authoritative: true, lost: false, supports_records: true }]
    }
    if (path === 'api/dns/records' && req.method() === 'GET') {
      data = {
        zone: { id: 2, domain: 'tc.example', provider: 'tencentcloud', supports_records: true, unsupported_fields: ['proxied'] },
        records: [],
      }
    }
    if (path === 'api/dns/records' && req.method() === 'POST') {
      savedBody = req.postDataJSON()
      data = { record: savedBody, conflicts: [] }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/domains/records?zone=2')
  await page.getByRole('button', { name: '添加记录' }).click()
  const modal = page.locator('.n-modal').filter({ hasText: '添加解析记录' })
  await modal.locator('.n-form-item').filter({ hasText: '名称' }).locator('input').fill('www')
  await modal.locator('.n-form-item').filter({ hasText: '值' }).locator('input').fill('2.3.4.5')
  const lineInput = modal.locator('.n-form-item').filter({ hasText: '线路' }).locator('input')
  const weightInput = modal.locator('.n-form-item').filter({ hasText: '权重' }).locator('input')
  await expect(lineInput).toBeEnabled()
  await expect(weightInput).toBeEnabled()
  await lineInput.fill('电信')
  await weightInput.fill('10')
  await modal.getByRole('button', { name: '保存' }).click()
  await expect.poll(() => savedBody).not.toBeNull()
  expect(savedBody).toMatchObject({ type: 'A', name: 'www', value: '2.3.4.5', line: '电信', weight: 10 })
})

test('华为云多值记录逐条展开并支持单值编辑', async ({ page }) => {
  let savedBody: Record<string, any> | null = null
  await page.route('https://panel.test/entry/**', async (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/dns/zones') {
      data = [{ id: 3, account_id: 3, account_name: '华为云', domain: 'hw.example', provider: 'huaweicloud', authoritative: true, lost: false, supports_records: true }]
    }
    if (path === 'api/dns/records' && req.method() === 'GET') {
      data = {
        zone: { id: 3, domain: 'hw.example', provider: 'huaweicloud', supports_records: true, unsupported_fields: ['line', 'weight', 'priority', 'proxied'] },
        records: [
          { record_id: 'rs1', type: 'A', name: 'www.hw.example', value: '1.1.1.1', ttl: 300, priority: 0, line: '', weight: 0, proxied: -1, values: ['1.1.1.1', '2.2.2.2'] },
        ],
      }
    }
    if (path === 'api/dns/records/rs1' && req.method() === 'POST') {
      savedBody = req.postDataJSON()
      data = { record: savedBody, conflicts: [] }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/domains/records?zone=3')
  await expect(page.getByText('1.1.1.1')).toBeVisible()
  await expect(page.getByText('2.2.2.2')).toBeVisible()
  await page.locator('tbody tr').nth(1).getByRole('button', { name: '编辑' }).click()
  const modal = page.locator('.n-modal').filter({ hasText: '修改解析记录' })
  await expect(modal.locator('.n-form-item').filter({ hasText: '名称' }).locator('input')).toBeDisabled()
  await modal.getByPlaceholder('A/AAAA 填 IP，CNAME 填目标域名，TXT 填文本').fill('3.3.3.3')
  await modal.getByRole('button', { name: '保存' }).click()
  await expect.poll(() => savedBody).not.toBeNull()
  expect(savedBody).toMatchObject({ record_id: 'rs1', old_value: '2.2.2.2', value: '3.3.3.3' })
})

test('不支持记录管理的服务商展示提示并禁用写操作', async ({ page }) => {
  await page.route('https://panel.test/entry/**', async (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/dns/zones') {
      data = [{ id: 4, account_id: 4, account_name: 'Generic', domain: 'gen.example', provider: 'generic', authoritative: true, lost: false, supports_records: false }]
    }
    if (path === 'api/dns/records' && req.method() === 'GET') {
      data = {
        zone: { id: 4, domain: 'gen.example', provider: 'generic', supports_records: false, unsupported_fields: [] },
        records: [],
      }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/domains/records?zone=4')
  await expect(page.getByText('当前 DNS 服务商仅用于证书签发，不支持在此管理解析记录。')).toBeVisible()
  await expect(page.getByRole('button', { name: '添加记录' })).toBeDisabled()
  await expect(page.getByRole('button', { name: '同步' })).toBeDisabled()
})

import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('已接管的 HTTPS 反代站点可批量添加、修改和删除域名（含端口）', async ({ page }) => {
  const site = {
    id: 42,
    name: 'example.test',
    type: 'proxy',
    domains: ['example.test', 'u.example.test', 'ucn.example.test'],
    root: '/www/wwwroot/example.test',
    proxy_target: 'http://127.0.0.1:8080',
    ssl: true,
    enabled: true,
    waf: false,
    custom_config: true,
    remark: '从宝塔接管',
  }

  const addPayloads: unknown[] = []
  const updatePayloads: unknown[] = []
  const deletePayloads: unknown[] = []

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
    if (path === 'api/sites/42') data = site
    if (path === 'api/sites/42/domains') {
      const body = req.postDataJSON()
      addPayloads.push(body)
      const incoming: string[] = Array.isArray(body.domains) ? body.domains : [body.domains]
      site.domains = [...site.domains, ...incoming]
      data = site
    }
    if (path === 'api/sites/42/domains/update') {
      const body = req.postDataJSON()
      updatePayloads.push(body)
      site.domains = site.domains.map((d) => (d === body.old_domain ? body.new_domain : d))
      data = site
    }
    if (path === 'api/sites/42/domains/delete') {
      const body = req.postDataJSON()
      deletePayloads.push(body)
      site.domains = site.domains.filter((d) => d !== body.domain)
      data = site
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/sites')

  // 点击域名列直达「域名管理」页签
  await page.locator('.clickable-domains').click()
  const drawer = page.locator('.n-drawer').filter({ hasText: '站点设置 · example.test' })
  await expect(drawer).toBeVisible()
  await expect(drawer.getByText('当前站点使用自定义配置，增删改域名会自动同步更新配置文件中的 server_name 与自定义监听端口')).toBeVisible()
  await expect(drawer.getByText('已绑定域名（3）')).toBeVisible()

  // 关闭后再点「设置」按钮也应直达「域名管理」
  await page.keyboard.press('Escape')
  await expect(drawer).toBeHidden()
  await page.getByRole('button', { name: '设置', exact: true }).click()
  await expect(drawer).toBeVisible()
  await expect(drawer.getByText('已绑定域名（3）')).toBeVisible()

  // 批量增加域名（含自定义端口）
  await drawer.locator('.domain-add-box textarea').fill('api.example.test\nadmin.example.test:8080')
  await drawer.getByRole('button', { name: '添加', exact: true }).click()
  await expect.poll(() => addPayloads.length).toBe(1)
  expect(addPayloads[0]).toEqual({ domains: ['api.example.test', 'admin.example.test:8080'] })
  await expect(drawer.getByText('已绑定域名（5）')).toBeVisible()
  await expect(drawer.locator('.domain-row').filter({ hasText: 'api.example.test' }).locator('.domain-col-port')).toHaveText('80')
  await expect(drawer.locator('.domain-row').filter({ hasText: 'admin.example.test' }).locator('.domain-col-port')).toHaveText('8080')

  // 修改域名与端口
  const targetRow = drawer.locator('.domain-row').filter({ hasText: 'u.example.test' })
  await targetRow.getByRole('button', { name: '修改', exact: true }).click()
  await drawer.getByPlaceholder('域名，如 www.example.com').fill('v2.example.test')
  await drawer.getByPlaceholder('80', { exact: true }).fill('65536')
  await drawer.getByRole('button', { name: '保存', exact: true }).click()
  await expect(page.getByText('端口须为 1–65535 之间的整数')).toBeVisible()
  expect(updatePayloads).toHaveLength(0)
  await drawer.getByPlaceholder('80', { exact: true }).fill('8443')
  await drawer.getByRole('button', { name: '保存', exact: true }).click()
  await expect.poll(() => updatePayloads.length).toBe(1)
  expect(updatePayloads[0]).toEqual({ old_domain: 'u.example.test', new_domain: 'v2.example.test:8443' })
  await expect(drawer.locator('.domain-row').filter({ hasText: 'v2.example.test' }).locator('.domain-col-port')).toHaveText('8443')

  // 删除域名直到只剩 1 个，确认删除按钮禁用
  for (const dom of ['ucn.example.test', 'api.example.test', 'admin.example.test:8080', 'v2.example.test:8443']) {
    const host = dom.split(':')[0]
    const row = drawer.locator('.domain-row').filter({ hasText: host }).first()
    await row.getByRole('button', { name: '删除', exact: true }).click()
    await page.locator('.n-popconfirm').getByRole('button', { name: '确认' }).click()
  }
  await expect.poll(() => deletePayloads.length).toBe(4)
  await expect(drawer.getByText('已绑定域名（1）')).toBeVisible()
  await expect(drawer.locator('.domain-row').filter({ hasText: 'example.test' }).getByRole('button', { name: '删除', exact: true })).toBeDisabled()
})

test('手机端普通站点添加冲突时保留输入，修改主域名同步更新列表', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  const site = {
    id: 7, name: 'blog', type: 'static', domains: ['blog.test'], enabled: true,
    root: '/www/wwwroot/blog', ssl: false, waf: false, custom_config: false,
  }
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
    if (path === 'api/sites/7/domains') {
      return route.fulfill({ status: 409, json: { ok: false, error: '域名已被其他站点绑定' } })
    }
    if (path === 'api/sites/7/domains/update') {
      expect(req.postDataJSON()).toEqual({ old_domain: 'blog.test', new_domain: 'new.test' })
      data = { ...site, domains: ['new.test'] }
    }
    await route.fulfill({ json: { ok: true, data } })
  })
  await page.goto('https://panel.test/entry/#/sites')
  await page.locator('.clickable-domains').click()
  const drawer = page.locator('.n-drawer')
  const input = drawer.locator('.domain-add-box textarea')
  await input.fill('taken.test')
  await drawer.getByRole('button', { name: '添加', exact: true }).click()
  await expect(page.getByText('添加域名失败：域名已被其他站点绑定')).toBeVisible()
  await expect(input).toHaveValue('taken.test')
  await drawer.getByRole('button', { name: '修改', exact: true }).click()
  await drawer.getByPlaceholder('域名，如 www.example.com').fill('new.test')
  const save = drawer.getByRole('button', { name: '保存', exact: true })
  await expect(save).toBeInViewport()
  await save.click()
  await expect(drawer.locator('.domain-text')).toHaveText('new.test')
  await expect(page.locator('.clickable-domains')).toHaveText('new.test')
  await expect(drawer.getByRole('button', { name: '删除', exact: true })).toBeDisabled()
})

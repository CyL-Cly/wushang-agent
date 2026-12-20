import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

test('宝塔单站与全部接管均需确认，批量包含筛选外站点并保留失败项', async ({ page }) => {
  const sites = [-1, -2, -3, 4].map(id => ({
    id, source: id < 0 ? 'baota' : '', name: 'site' + Math.abs(id) + '.test',
    type: 'static', domains: ['site' + Math.abs(id) + '.test'], enabled: true, root: '/www/test',
  }))
  const calls: number[] = []
  await page.route('https://panel.test/entry/**', async route => {
    const req = route.request()
    const path = new URL(req.url()).pathname.slice('/entry/'.length)
    if (!path || /^assets\/[\w.-]+$/.test(path))
      return route.fulfill({ path: resolve(process.env.PANEL_TEST_DIST || 'dist', path || 'index.html') })
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { username: 'admin', role: 'admin' } }
    if (path === 'api/webserver') data = { installed: true }
    if (path === 'api/sites') data = sites
    if (path === 'api/sites/takeover') {
      const body = req.postDataJSON()
      const site = sites.find(s => s.id === body.id)!
      expect(body).toEqual({ id: site.id, name: site.name, confirm: true })
      calls.push(site.id)
      if (site.id === -2) return route.fulfill({ status: 409, json: { ok: false, error: '域名已由面板管理' } })
      site.id = -site.id
      site.source = ''
      data = { ...site, backup: '/backup/' + site.name }
    }
    await route.fulfill({ json: { ok: true, data } })
  })
  await page.goto('https://panel.test/entry/#/sites')
  const button = (name: string) => page.getByRole('button', { name, exact: true })
  await expect(button('接管')).toHaveCount(3)
  await button('接管').first().click()
  await button('取消').click()
  expect(calls).toEqual([])
  await button('接管').first().click()
  await button('确认接管').click()
  await expect(page.getByText('备份位置 /backup/site1.test')).toBeVisible()
  await button('关闭').click()
  expect(calls).toEqual([-1])
  const search = page.getByPlaceholder('搜索站点名、域名、目录或备注')
  await search.fill('site2.test')
  await expect(button('接管')).toHaveCount(1)
  await button('接管全部').click()
  await expect(page.getByText(/将逐个接管全部 2 个/)).toBeVisible()
  await button('确认接管全部').click()
  await expect(page.getByText(/成功 1 个，失败 1 个/)).toBeVisible()
  await expect(page.getByText('域名已由面板管理')).toBeVisible()
  expect(calls).toEqual([-1, -2, -3])
  await button('关闭').click()
  await search.fill('')
  await expect(button('接管')).toHaveCount(1)
  await expect(button('设置')).toHaveCount(3)
})

import { expect, test, type Page, type Route } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

function serveStatic(route: Route, path: string): boolean {
  if (!path || /^assets\/[\w.-]+$/.test(path)) {
    void route.fulfill({ path: resolve('dist', path || 'index.html') })
    return true
  }
  return false
}

function localStamp(epochSec: number): string {
  const d = new Date(epochSec * 1000)
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

const NOW_SEC = Math.floor(Date.now() / 1000)

function makeSiteFixtures() {
  const domains = [
    ['www.alpha.com'], ['api.alpha.com'], ['alpha.com'],
    ['beta.com'], ['app.beta.com'],
    ['gamma.com'], ['shop.gamma.com'],
    ['omega.com'], ['api.omega.com'],
    ['expired.com'],
  ]
  const sites = domains.map((d, i) => ({
    id: i + 1,
    name: `proxy-${i + 1}`,
    type: 'proxy',
    domains: [d[0]],
    root: '',
    proxy_target: `http://127.0.0.1:${3000 + i}`,
    ssl: true,
    ssl_mode: i === 0 ? 'custom' : 'letsencrypt',
    force_https: i === 0,
    enabled: true,
    waf: false,
    custom_config: false,
    remark: '',
  }))
  sites.push(
    { ...sites[0], id: 11, name: 'docs-static', type: 'static', domains: ['docs.local'], root: '/www/wwwroot/docs', proxy_target: '', ssl: false, ssl_mode: '', force_https: false },
    { ...sites[0], id: 12, name: 'status-static', type: 'static', domains: ['status.local'], root: '/www/wwwroot/status', proxy_target: '', ssl: false, ssl_mode: '', force_https: false },
  )
  return sites
}

test('证书到期健康度汇总、最快到期排序、分级徽标、绑定域名计数与即时筛选', async ({ page }) => {
  const sites = makeSiteFixtures()
  const certs = [
    { id: 5, domain: 'alpha.com', covers: 'alpha.com + *.alpha.com', san: 'alpha.com, *.alpha.com', status: 'issued', days_left: 88, expires: NOW_SEC + 88 * 86400, deployed_sites: 3, auto_renew: true, provider_name: 'Cloudflare', account_name: '主账号' },
    { id: 4, domain: 'beta.com', covers: 'beta.com + *.beta.com', san: 'beta.com, *.beta.com', status: 'issued', days_left: 20, expires: NOW_SEC + 20 * 86400, deployed_sites: 2, auto_renew: true, provider_name: 'Cloudflare', account_name: '主账号' },
    { id: 3, domain: 'gamma.com', covers: 'gamma.com + *.gamma.com', san: 'gamma.com, *.gamma.com', status: 'issued', days_left: 6, expires: NOW_SEC + 6 * 86400, deployed_sites: 2, auto_renew: true, provider_name: 'Cloudflare', account_name: '主账号' },
    { id: 2, domain: 'expired.com', covers: 'expired.com + *.expired.com', san: 'expired.com, *.expired.com', status: 'expired', days_left: -2, expires: NOW_SEC - 2 * 86400, deployed_sites: 1, auto_renew: false, provider_name: 'Cloudflare', account_name: '主账号' },
    { id: 1, domain: 'omega.com', covers: 'omega.com + *.omega.com', san: 'omega.com, *.omega.com', status: 'issued', days_left: 12, expires: NOW_SEC + 12 * 86400, deployed_sites: 2, auto_renew: true, provider_name: 'Cloudflare', account_name: '主账号' },
  ].map((c) => ({ ...c, not_after: localStamp(c.expires) }))

  const certBySite: Record<number, (typeof certs)[number] | null> = {
    1: certs[0], 2: certs[0], 3: certs[0],
    4: certs[1], 5: certs[1],
    6: certs[2], 7: certs[2],
    8: certs[4], 9: certs[4],
    10: certs[3],
    11: null, 12: null,
  }

  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (serveStatic(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/dns/accounts') data = [{ id: 1, name: '主账号', provider_name: 'Cloudflare', type: 'cloudflare' }]
    if (path === 'api/dns/zones') {
      data = ['alpha.com', 'beta.com', 'gamma.com', 'delta.com', 'omega.com'].map((domain, i) => ({
        id: i + 1, account_id: 1, domain, authoritative: true, lost: false, cert_status: 'issued',
      }))
    }
    if (path === 'api/dns/renewal') data = { acme_installed: true, acme_version: '3.1.0', timer_installed: true, cron_installed: false, default_ca: 'letsencrypt' }
    if (path === 'api/certificates') data = certs
    if (path === 'api/sites') data = sites
    const m = path.match(/^api\/sites\/(\d+)\/ssl$/)
    if (m) {
      const id = Number(m[1])
      const c = certBySite[id]
      const s = sites.find((x) => x.id === id)!
      data = c
        ? { ssl: true, ssl_mode: s.ssl_mode, force_https: s.force_https, cert: { days_left: c.days_left, not_after: c.not_after, subject: 'CN=' + c.domain, issuer: "Let's Encrypt" } }
        : { ssl: false }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/ssl/certificates')

  // 1) 健康度汇总卡片与绑定域名总数
  const summary = page.locator('[data-testid="cert-health-summary"]')
  await expect(summary).toBeVisible()
  await expect(summary.locator('.health-stat[data-bucket="ok"] .health-stat-val')).toHaveText('1')
  await expect(summary.locator('.health-stat[data-bucket="warning"] .health-stat-val')).toHaveText('1')
  await expect(summary.locator('.health-stat[data-bucket="critical"] .health-stat-val')).toHaveText('2')
  await expect(summary.locator('.health-stat[data-bucket="expired"] .health-stat-val')).toHaveText('1')
  // 泛域名证书 5 张
  await expect(summary.locator('.health-stat[data-bucket="all"]')).toContainText('泛域名证书 5 张')
  // 10 个已开 HTTPS 站点的去重绑定域名数
  await expect(summary.locator('.health-bind-stats .bind-num').first()).toHaveText('10')

  // 2) 主表保持第一个 .n-data-table，按剩余天数从近到远排序
  const mainTable = page.locator('.n-data-table').first()
  await expect(mainTable).toHaveClass(/n-data-table/)
  await expect(page.locator('.cert-main-card .n-data-table')).toHaveCount(1)
  const domainCells = mainTable.locator('tbody tr .cert-domain')
  await expect(domainCells).toHaveText(['expired.com', 'gamma.com', 'omega.com', 'beta.com', 'alpha.com'])

  // 分级徽标：已过期 critical 深红、<15 紧急红、<30 临期琥珀、正常绿
  await expect(mainTable.locator('.cert-expiry-tag[data-level="expired"]')).toContainText('已过期')
  await expect(mainTable.locator('.cert-expiry-tag[data-level="critical"]')).toHaveCount(2)
  await expect(mainTable.locator('.cert-expiry-tag[data-level="warning"]')).toContainText('临期 20 天')
  await expect(mainTable.locator('.cert-expiry-tag[data-level="ok"]')).toContainText('正常 88 天')
  // 绑定域名列（alpha 被 3 个站点域名覆盖，其中泛域名 *.alpha.com 覆盖 www/api）
  const alphaRow = mainTable.locator('tbody tr').filter({ hasText: 'alpha.com' }).first()
  await expect(alphaRow.locator('.cert-bound-domains')).toHaveText('绑定域名 3')

  // 3) 即时搜索（无需回车）与健康卡片点击过滤
  const searchInput = page.getByPlaceholder('搜索域名')
  await searchInput.fill('omega')
  await expect(mainTable.locator('tbody tr')).toHaveCount(1)
  await expect(domainCells).toHaveText(['omega.com'])
  await searchInput.fill('')
  await expect(mainTable.locator('tbody tr')).toHaveCount(5)

  await summary.locator('.health-stat[data-bucket="critical"]').click()
  await expect(mainTable.locator('tbody tr')).toHaveCount(2)
  await expect(domainCells).toHaveText(['gamma.com', 'omega.com'])
  await summary.locator('.health-stat[data-bucket="all"]').click()
  await expect(mainTable.locator('tbody tr')).toHaveCount(5)

  // 最快到期速览 chip 点击直达表格过滤，重置恢复
  await summary.locator('.soonest-chip').first().click()
  await expect(mainTable.locator('tbody tr')).toHaveCount(1)
  await expect(domainCells).toHaveText(['expired.com'])
  await page.locator('.reset-cert-filter').click()
  await expect(mainTable.locator('tbody tr')).toHaveCount(5)

  // 4) 站点证书绑定列表完整展示 12 个真实站点绑定，并支持即时搜索
  const bindingsCard = page.locator('.cert-bindings-card')
  await expect(bindingsCard).toBeVisible()
  await expect(bindingsCard.locator('.bindings-table tbody tr')).toHaveCount(12)
  await bindingsCard.getByPlaceholder('搜索绑定域名或站点').fill('alpha')
  await expect(bindingsCard.locator('.bindings-table tbody tr')).toHaveCount(3)
  await expect(bindingsCard.locator('.bindings-table .cert-expiry-tag').first()).toContainText('88')
})

test('任务日志跨任务关键词搜索、级别过滤、快速跳转定位与自动吸底开关', async ({ page }) => {
  // 构造与真实生产规模一致的 6 个任务、共 403 行日志
  const logs: Record<string, string> = {}
  const makeLines = (total: number, specials: Record<number, string>) =>
    Array.from({ length: total }, (_, i) => specials[i + 1] || `[2026-12-27 10:00:${String(i % 60).padStart(2, '0')}] 常规处理输出第 ${i + 1} 行`).join('\n') + '\n'

  logs['101'] = makeLines(80, { 1: '$ acme.sh --issue -d example.com', 10: 'WARNING: slow DNS propagation on resolver', 80: '证书已签发 example.com' })
  logs['102'] = makeLines(70, { 5: 'acme.sh 申请证书 example.org', 40: 'ERROR: verification failed for example.org', 64: 'Fatal: could not obtain certificate' })
  logs['103'] = makeLines(60, { 20: '警告：磁盘剩余空间不足 15%', 60: 'cron job finished' })
  logs['104'] = makeLines(63, { 30: 'make test summary: 0 failed, 0 errors', 63: 'Setting up package complete' })
  logs['105'] = makeLines(70, { 1: '开始同步 DNS 解析记录', 70: '本轮同步完成' })
  logs['106'] = makeLines(60, { 12: '下载依赖包中...', 60: '任务已中断' })

  const tasks = [
    { id: '101', name: '申请证书 example.com', kind: 'ssl-issue', state: 'success', progress: 100, created: 1700000101 },
    { id: '102', name: '申请证书 example.org', kind: 'ssl-issue', state: 'failed', progress: 60, created: 1700000102 },
    { id: '103', name: '计划任务：清理磁盘', kind: 'cron', state: 'success', progress: 100, created: 1700000103 },
    { id: '104', name: '安装 Redis', kind: 'install', state: 'success', progress: 100, created: 1700000104 },
    { id: '105', name: 'DNS 记录同步', kind: 'dns-sync', state: 'running', progress: 45, created: 1700000105 },
    { id: '106', name: '安装 Docker', kind: 'install', state: 'interrupted', progress: 10, created: 1700000106 },
  ]

  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (serveStatic(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = tasks
    const m = path.match(/^api\/tasks\/(\d+)$/)
    if (m && logs[m[1]]) {
      const t = tasks.find((x) => x.id === m[1])!
      data = { ...t, log: logs[m[1]] }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/tasks')
  await expect(page.locator('.task-card')).toHaveCount(6)
  // 回归保护：.task-tools 下仍只有刷新一个按钮
  await expect(page.locator('.task-tools button')).toHaveCount(1)

  const panel = page.locator('.task-log-panel')
  await expect(panel).toBeVisible()

  // 1) 级别过滤「错误」：只出现错误日志，不误判 "0 failed"
  await panel.locator('.log-level-btn[data-level="error"]').click()
  await expect(panel.locator('.log-stream-row').first()).toBeVisible()
  await expect.poll(() => panel.locator('.log-stream-row').count()).toBeGreaterThanOrEqual(2)
  for (const lv of await panel.locator('.log-stream-row').evaluateAll((els) => els.map((e) => e.getAttribute('data-level')))) {
    expect(lv).toBe('error')
  }
  await expect(panel.locator('.task-log-stream')).toContainText('ERROR: verification failed for example.org')
  await expect(panel.locator('.task-log-stream')).not.toContainText('0 failed')
  await expect(panel.locator('.task-log-stream')).not.toContainText('WARNING: slow DNS propagation')

  // 2) 「警告」级别阈值包含警告与错误
  await panel.locator('.log-level-btn[data-level="warn"]').click()
  await expect(panel.locator('.task-log-stream')).toContainText('WARNING: slow DNS propagation')
  await expect(panel.locator('.task-log-stream')).toContainText('警告：磁盘剩余空间不足 15%')
  await expect(panel.locator('.task-log-stream')).toContainText('ERROR: verification failed')

  // 3) 关键词即时搜索 + 点击结果快速跳转展开对应任务并高亮该行
  await panel.locator('.log-level-btn[data-level="all"]').click()
  await panel.locator('.task-log-search input').fill('slow DNS propagation')
  await expect(panel.locator('.log-stream-row')).toHaveCount(1)
  await expect(panel.locator('.log-match-count')).toContainText('显示 1 / 1 行')
  await panel.locator('.log-stream-row').first().click()

  const card101 = page.locator('.task-card[data-task-id="101"]')
  await expect(card101.locator('.task-detail')).toBeVisible()
  const targetLine = card101.locator('.task-log-line.is-jump-target')
  await expect(targetLine).toContainText('WARNING: slow DNS propagation')
  await expect(targetLine).toHaveAttribute('data-level', 'warn')
  // 搜索过滤期间任务卡片列表仍保留全部 6 个任务，方便浏览
  await expect(page.locator('.task-card')).toHaveCount(6)

  await panel.locator('.clear-log-filter-btn').click()
  await expect(panel.locator('.log-level-btn[data-level="all"]')).toHaveClass(/active/)

  // 4) 自动吸底开关：默认开启，展开长日志自动滚到底部；关闭后不强制吸底；重新开启回到末尾
  const card102 = page.locator('.task-card[data-task-id="102"]')
  await card102.locator('.task-row').click()
  const pre = card102.locator('.task-log-pre')
  await expect(pre.locator('.task-log-line')).toHaveCount(70)
  await expect.poll(() => pre.evaluate((el) => el.scrollTop)).toBeGreaterThan(0)

  const topSwitch = panel.getByRole('switch', { name: '自动吸底' })
  await expect(topSwitch).toHaveAttribute('aria-checked', 'true')
  await topSwitch.click()
  await expect(topSwitch).toHaveAttribute('aria-checked', 'false')
  await expect(card102.getByRole('switch', { name: '自动吸底' })).toHaveAttribute('aria-checked', 'false')

  // 关闭自动吸底后，卡片内独立关键词过滤生效（排除 0 failed 计数）
  await card102.getByPlaceholder('过滤当前任务日志').fill('ERROR')
  await expect(card102.locator('.task-log-line')).toHaveCount(1)
  await expect(card102.locator('.task-log-line')).toHaveAttribute('data-level', 'error')
  await card102.locator('.card-level-btn[data-level="all"]').click()
  await card102.locator('.card-log-search input').fill('')

  // 重新开启自动吸底 -> 展开日志吸回底部
  await topSwitch.click()
  await expect(topSwitch).toHaveAttribute('aria-checked', 'true')
  await expect.poll(() => pre.evaluate((el) => el.scrollHeight - el.scrollTop - el.clientHeight)).toBeLessThan(30)
})

test('网站视图：类型胶囊、即时搜索、SSL 到期筛选与 SSL 模式/到期徽标', async ({ page }) => {
  const sites = makeSiteFixtures()
  // 让 1 号 8 天紧急，3 号 12 天紧急，2 号 22 天临期，其余 SSL 站点 70 天正常
  const dayMap: Record<number, number> = { 1: 8, 2: 22, 3: 12 }
  const sitesData = sites.map((s) => ({
    ...s,
    ssl_mode: s.id === 11 || s.id === 12 ? '' : s.id === 4 ? 'self_signed' : s.id === 1 ? 'custom' : 'letsencrypt',
    force_https: s.id === 1,
  }))

  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (serveStatic(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/webserver') data = { installed: true }
    if (path === 'api/sites') data = sitesData
    if (path === 'api/certificates') data = []
    const m = path.match(/^api\/sites\/(\d+)\/ssl$/)
    if (m) {
      const id = Number(m[1])
      const s = sitesData.find((x) => x.id === id)!
      const dl = dayMap[id] ?? 70
      data = s.ssl
        ? { ssl: true, ssl_mode: s.ssl_mode, force_https: s.force_https, cert: { days_left: dl, not_after: localStamp(NOW_SEC + dl * 86400) } }
        : { ssl: false }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/sites')
  const rows = page.locator('.n-data-table-tbody .n-data-table-tr')
  await expect(rows).toHaveCount(12)

  // 1) 类型筛选胶囊（反代 10 / 静态 2 / 全部 12）
  await page.locator('.pill-btn').filter({ hasText: '反代' }).click()
  await expect(rows).toHaveCount(10)
  await page.locator('.pill-btn').filter({ hasText: '静态' }).click()
  await expect(rows).toHaveCount(2)
  await page.locator('.pill-btn').filter({ hasText: '全部' }).first().click()
  await expect(rows).toHaveCount(12)

  // 2) 即时关键词搜索（域名、目标地址）
  const input = page.getByPlaceholder('搜索站点名、域名、目录或备注')
  await input.fill('api.alpha.com')
  await expect(rows).toHaveCount(1)
  await input.fill('127.0.0.1:3004')
  await expect(rows).toHaveCount(1)
  await input.fill('')

  // 3) SSL 到期筛选（紧急 <15 天 -> 站点 1 和 3，共 2 行）
  await expect(page.locator('.n-data-table .cert-expiry-tag')).toHaveCount(10)
  await page.locator('.site-ssl-expiry-select').click()
  await page.locator('.n-base-select-option').filter({ hasText: '证书紧急 (<15天)' }).click()
  await expect(rows).toHaveCount(2)
  await expect(page.locator('.n-data-table .cert-expiry-tag[data-level="critical"]')).toHaveCount(2)
  // 正常 >=30 天过滤
  await page.locator('.site-ssl-expiry-select').click()
  await page.locator('.n-base-select-option').filter({ hasText: '证书正常 (≥30天)' }).click()
  await expect(rows).toHaveCount(7)
  await expect(page.locator('.n-data-table .cert-expiry-tag[data-level="ok"]')).toHaveCount(7)

  // 4) 重置后验证 SSL 模式与强制跳转徽标、临期徽标
  await page.locator('.reset-site-filter').click()
  await expect(rows).toHaveCount(12)
  await expect(page.locator('.site-ssl-mode-tag').filter({ hasText: '自定义证书' })).toHaveCount(1)
  await expect(page.locator('.site-ssl-mode-tag').filter({ hasText: '自签证书' })).toHaveCount(1)
  await expect(page.locator('.site-ssl-mode-tag').filter({ hasText: 'ACME 证书' }).first()).toBeVisible()
  await expect(page.locator('.site-force-https-tag')).toHaveCount(1)
  await expect(page.locator('.n-data-table .cert-expiry-tag[data-level="warning"]')).toHaveCount(1)
})

test('智能侧栏：核心项优先、低频空闲功能弱化与 0 计数角标、真实数据变化后动态更新', async ({ page }) => {
  let ddnsRules: unknown[] = []
  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (serveStatic(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, panel_name: 'Wushang', version: '2.4.0', user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/overview') {
      data = { host: { hostname: 'h', os: 'Linux', cores: 2, uptime: 100, ips: [] }, cpu: { usage: 10, cores: 2, load: [0.1, 0.1, 0.1] }, mem: { total: 1000, used: 100, percent: 10 }, disks: [], net: { up: 0, down: 0, interfaces: [] }, io: { read: 0, write: 0 }, counts: { sites: 12, sites_enabled: 12 }, chart: { cpu: [], mem: [], net_in: [], net_out: [], t: [] } }
    }
    if (path === 'api/software') data = { tools: [] }
    if (path === 'api/certificates') data = []
    if (path === 'api/dns/zones') data = []
    if (path === 'api/dns/ddns') data = { rules: ddnsRules, note: '' }
    if (path === 'api/dns/failover') data = { rules: [], note: '' }
    if (path === 'api/cron') data = []
    if (path === 'api/backup') data = []
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/')
  const sider = page.locator('.sider')
  await expect(sider).toBeVisible()

  // 网站、SSL 证书、域名按核心工作流靠前排列
  const ySites = (await sider.getByText('网站', { exact: true }).boundingBox())!.y
  const ySsl = (await sider.getByText('SSL 证书', { exact: true }).boundingBox())!.y
  const yDns = (await sider.getByText('域名', { exact: true }).boundingBox())!.y
  expect(ySites).toBeLessThan(ySsl)
  expect(ySsl).toBeLessThan(yDns)

  // 计划任务、备份恢复直接显示轻量 0 角标并弱化
  await expect(sider.locator('[data-nav-key="cron"] .nav-count-badge')).toHaveText('0')
  await expect(sider.locator('[data-nav-key="cron"] .nav-leaf-text')).toHaveClass(/is-idle/)
  await expect(sider.locator('[data-nav-key="backup"] .nav-count-badge')).toHaveText('0')

  // 展开域名子菜单：常用项在前，DDNS / 解析监控 / 故障切换带分隔线和弱化角标，入口不隐藏
  await sider.getByText('域名', { exact: true }).click()
  await expect(sider.getByText('DDNS', { exact: true })).toBeVisible()
  await expect(sider.locator('[data-nav-key="ddns"] .nav-count-badge')).toHaveText('0')
  await expect(sider.locator('[data-nav-key="ddns"] .nav-leaf-text')).toHaveClass(/is-idle/)

  // 点击 DDNS 仍可正常导航
  await sider.getByText('DDNS', { exact: true }).click()
  await expect(page).toHaveURL(/#\/domains\/ddns$/)
  await expect(page.locator('.ws-page-title')).toHaveText('DDNS 动态解析')

  // 新增真实 DDNS 规则后离开该模块，角标自动刷新为真实数量并取消弱化
  ddnsRules = [{ id: 1 }, { id: 2 }, { id: 3 }]
  await sider.getByText('首页', { exact: true }).click()
  await expect(page).toHaveURL(/#\/$/)
  await expect(sider.locator('[data-nav-key="ddns"] .nav-count-badge')).toHaveText('3', { timeout: 6000 })
  await expect(sider.locator('[data-nav-key="ddns"] .nav-leaf-text')).not.toHaveClass(/is-idle/)
})

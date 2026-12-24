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

test('首页宝塔式仪表盘：环形盘、概览卡、趋势 Tab、首页软件、备忘录持久化与磁盘跳转', async ({ page }) => {
  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, panel_name: 'Wushang 测试面板', version: '2.2.0', user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = [{ id: 't1', name: '后台示例任务', state: 'running', progress: 35, created: 1700000000 }]
    if (path === 'api/overview') {
      data = {
        time: 1700000100,
        host: {
          hostname: 'prod-node-1',
          os: 'Ubuntu 24.04',
          kernel: '6.8.0',
          arch: 'x86_64',
          cpu_model: 'AMD EPYC',
          cores: 4,
          uptime: 86400 * 3,
          boot_time: 1699740900,
          ips: ['10.0.0.8', '192.168.1.8'],
        },
        cpu: { usage: 24.5, cores: 4, model: 'AMD EPYC', load: [0.42, 0.38, 0.31], processes: 128 },
        mem: { total: 8 * 1024 ** 3, used: 3 * 1024 ** 3, available: 5 * 1024 ** 3, cached: 1024 ** 3, percent: 37.5, swap_total: 0, swap_used: 0 },
        disks: [{ device: '/dev/vda1', mount: '/', fs: 'ext4', total: 100 * 1024 ** 3, used: 42 * 1024 ** 3, avail: 58 * 1024 ** 3, percent: 42 }],
        net: {
          up: 102400,
          down: 204800,
          total_up: 1024 ** 3,
          total_down: 2 * 1024 ** 3,
          interfaces: [{ name: 'eth0', rx: 2 * 1024 ** 3, tx: 1024 ** 3, rx_speed: 204800, tx_speed: 102400 }],
        },
        io: { read: 512000, write: 256000, read_total: 5 * 1024 ** 3, write_total: 2 * 1024 ** 3 },
        counts: { sites: 3, sites_enabled: 2 },
        chart: { cpu: [12, 20, 24.5], mem: [35, 36, 37.5], net_in: [100000, 150000, 204800], net_out: [50000, 80000, 102400], t: [1700000090, 1700000095, 1700000100] },
      }
    }
    if (path === 'api/software') {
      data = {
        openresty: { installed: true, running: true, version: '1.27.1.2' },
        nginx: { installed: false, running: false, version: '' },
        redis: { installed: true, running: false, version: '7.0.15' },
        docker: { installed: false, running: false, version: '' },
        nodejs: { installed: false, version: '' },
        tools: [],
      }
    }
    if (path === 'api/certificates') data = [{ id: 1, status: 'issued', days_left: 12 }, { id: 2, status: 'issued', days_left: 80 }]
    if (path === 'api/cron') data = [{ id: 1, enabled: true }, { id: 2, enabled: false }]
    if (path === 'api/docker') data = { installed: true, running: 2, total: 4 }
    if (path === 'api/security/overview') data = { firewall_enabled: true, high: 0 }
    if (path === 'api/files') {
      data = { path: '/', parent: '/', entries: [{ name: 'www', path: '/www', is_dir: true, is_link: false, size: 0, mode: 0o755, perm: 'drwxr-xr-x', mtime: 1700000000, owner: 'root', group: 'root', uid: 0, gid: 0 }], usage: { total: 100 * 1024 ** 3, avail: 58 * 1024 ** 3 } }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/')
  // 系统信息条 & 环形仪表盘
  await expect(page.getByText('prod-node-1')).toBeVisible()
  await expect(page.getByText('负载状态')).toBeVisible()
  await expect(page.getByText('运行流畅')).toBeVisible()
  await expect(page.locator('.gauge-item')).toHaveCount(4)
  // 任务胶囊
  await expect(page.locator('.task-pill')).toContainText('1 个任务进行中')
  // 概览 6 宫格
  await expect(page.locator('.ov-card')).toHaveCount(6)
  await expect(page.getByText('1 个即将过期')).toBeVisible()
  await expect(page.getByText('2/4')).toBeVisible()
  // 首页软件卡片
  await expect(page.locator('.sw-tile')).toHaveCount(2)
  await expect(page.locator('.sw-tile').filter({ hasText: 'OpenResty' })).toBeVisible()
  // 趋势图 Tab 切换
  await page.locator('.chart-tabs').getByText('磁盘 IO').click()
  await expect(page.getByText('实时读取')).toBeVisible()
  await page.locator('.chart-tabs').getByText('CPU / 内存').click()
  await expect(page.getByText('Swap')).toBeVisible()
  // 备忘录输入与持久化
  const memo = page.locator('.memo-area')
  await memo.fill('核心生产节点，每周日维护')
  await expect(page.getByText('已自动保存')).toBeVisible()
  await page.reload()
  await expect(page.locator('.memo-area')).toHaveValue('核心生产节点，每周日维护')
  // 点击磁盘环形盘跳转到 /files?path=/
  await page.locator('.gauge-item.clickable').first().click()
  await expect(page).toHaveURL(/#\/files\?path=(\/|%2F)/)
})

test('顶栏主题配色切换更新 CSS 变量，多标签栏支持新增切换与关闭', async ({ page }) => {
  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/overview') data = { host: { hostname: 'h1', os: 'Linux', cores: 2, uptime: 100, ips: [] }, cpu: { usage: 10, cores: 2, load: [0.1, 0.1, 0.1] }, mem: { total: 1000, used: 200, percent: 20 }, disks: [], net: { up: 0, down: 0, interfaces: [] }, io: { read: 0, write: 0 }, counts: { sites: 0, sites_enabled: 0 }, chart: { cpu: [], mem: [], net_in: [], net_out: [], t: [] } }
    if (path === 'api/webserver') data = { installed: true }
    if (path === 'api/sites') data = []
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/')
  // 默认宝塔绿
  const defaultPrimary = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--ws-primary').trim())
  expect(defaultPrimary).toBe('#20a53a')
  // 打开外观与配色弹出框并切换为极光蓝
  await page.getByTitle(/外观与配色/).click()
  await page.getByRole('button', { name: '切换配色：极光蓝' }).click()
  const bluePrimary = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--ws-primary').trim())
  expect(bluePrimary).toBe('#2563eb')
  // 刷新后保持
  await page.reload()
  const persistedPrimary = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--ws-primary').trim())
  expect(persistedPrimary).toBe('#2563eb')
  // 多标签栏：通过侧边栏菜单跳转到「全部网站」并关闭标签
  await page.locator('.sider').getByText('网站', { exact: true }).click()
  await page.locator('.sider').getByText('全部网站', { exact: true }).click()
  await expect(page).toHaveURL(/#\/sites$/)
  await expect(page.locator('.page-tab').filter({ hasText: '全部网站' })).toBeVisible()
  await page.locator('.page-tab').filter({ hasText: '全部网站' }).locator('.page-tab-close').click()
  await expect(page).toHaveURL(/#\/$/)
})

test('文件管理：收藏、右键菜单、权限 3x3 联动、编辑器保存保持打开', async ({ page }) => {
  let savedContent = ''
  const entries = [
    { name: 'app.conf', path: '/etc/nginx/app.conf', is_dir: false, is_link: false, size: 120, mode: 0o644, perm: '-rw-r--r--', mtime: 1700000000, owner: 'root', group: 'root', uid: 0, gid: 0 },
  ]
  await page.route('https://panel.test/entry/**', async (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/files') {
      data = { path: '/etc/nginx', parent: '/etc', entries, usage: { total: 10000, avail: 5000 } }
    }
    if (path === 'api/files/read') {
      data = { path: '/etc/nginx/app.conf', content: 'server {}', size: 9, perm: '-rw-r--r--' }
    }
    if (path === 'api/files/write') {
      savedContent = req.postDataJSON().content
      data = { ok: true }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/files?path=/etc/nginx')
  await expect(page.getByText('app.conf')).toBeVisible()
  // 收藏当前目录
  await page.locator('.bm-star').click()
  await expect(page.locator('.bm-chip.custom').filter({ hasText: 'nginx' })).toBeVisible()
  // 右键菜单
  await page.locator('.n-data-table-tbody .n-data-table-tr').first().click({ button: 'right' })
  await expect(page.getByText('复制完整路径')).toBeVisible()
  await page.getByText('修改权限').click()
  // 3x3 权限矩阵联动：初始 644，勾选所有者执行 (1) → 744
  const modal = page.locator('.n-modal').filter({ hasText: '修改权限' })
  await expect(modal.locator('input').first()).toHaveValue('644')
  await modal.locator('.perm-col').first().getByText('执行 (1)').click()
  await expect(modal.locator('input').first()).toHaveValue('744')
  await modal.getByRole('button', { name: '取消' }).click()
  await expect(modal).toBeHidden()
  // 编辑器保存后保持弹窗打开
  await page.getByText('app.conf', { exact: true }).click()
  const editorModal = page.locator('.n-modal').filter({ hasText: '/etc/nginx/app.conf' })
  await expect(editorModal).toBeVisible()
  await editorModal.getByRole('button', { name: '保存', exact: true }).click()
  await expect.poll(() => savedContent).toBe('server {}')
  await expect(editorModal).toBeVisible()
})

test('网站管理：筛选与搜索、目录跳转与点击 SSL 徽标直达 SSL 页签', async ({ page }) => {
  const sites = [
    { id: 1, name: 'blog', type: 'static', domains: ['blog.test'], root: '/www/wwwroot/blog', proxy_target: '', ssl: true, enabled: true, waf: true, custom_config: false, remark: '博客' },
    { id: 2, name: 'api', type: 'proxy', domains: ['api.test'], root: '', proxy_target: 'http://127.0.0.1:3000', ssl: false, enabled: false, waf: false, custom_config: false, remark: '接口' },
  ]
  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/webserver') data = { installed: true }
    if (path === 'api/sites') data = sites
    if (path === 'api/sites/2') data = sites[1]
    if (path === 'api/sites/2/ssl') data = { ssl: false }
    if (path === 'api/certificates') data = []
    if (path === 'api/files') data = { path: '/www/wwwroot/blog', parent: '/www/wwwroot', entries: [], usage: {} }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/sites')
  await expect(page.getByText('blog.test')).toBeVisible()
  await expect(page.getByText('api.test')).toBeVisible()
  // 筛选胶囊：未启用
  await page.locator('.pill-btn').filter({ hasText: '已停用' }).click()
  await expect(page.getByText('api.test')).toBeVisible()
  await expect(page.getByText('blog.test')).toHaveCount(0)
  // 点击「未部署 SSL」直达 SSL 页签
  await page.getByText('未部署 SSL').click()
  const drawer = page.locator('.n-drawer').filter({ hasText: '站点设置 · api' })
  await expect(drawer).toBeVisible()
  await expect(drawer.getByText('当前站点未启用 HTTPS')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(drawer).toBeHidden()
  // 切回全部并点击静态站点目录跳转文件管理
  await page.locator('.pill-btn').filter({ hasText: '全部' }).click()
  await page.locator('.root-link').filter({ hasText: '/www/wwwroot/blog' }).click()
  await expect(page).toHaveURL(/#\/files\?path=(\/www\/wwwroot\/blog|%2Fwww%2Fwwwroot%2Fblog)/)
})

test('监控页时间范围按钮触发查询，终端页可打开快捷命令库并添加自定义命令', async ({ page }) => {
  const historyMinutes: string[] = []
  await page.route('https://panel.test/entry/**', async (route) => {
    const url = new URL(route.request().url())
    const path = url.pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/monitor/history') {
      historyMinutes.push(url.searchParams.get('minutes') || '')
      data = [{ t: 1700000000, cpu: 15, load: 0.2, mem: 2 * 1024 ** 3, net_in: 1024, net_out: 2048, io_read: 512, io_write: 256 }]
    }
    if (path === 'api/monitor/processes') data = { items: [{ pid: 101, name: 'nginx', user: 'root', cpu: 2.3, mem: 50 * 1024 * 1024, threads: 1, status: 'S', path: '/usr/sbin/nginx' }] }
    if (path === 'api/monitor/network') data = { up: 100, down: 200, total_up: 1000, total_down: 2000, interfaces: [] }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/monitor')
  await page.getByText('24 小时', { exact: true }).click()
  await expect.poll(() => historyMinutes).toContain('1440')

  await page.goto('https://panel.test/entry/#/terminal')
  await page.getByRole('button', { name: '快捷命令' }).click()
  await expect(page.getByText('快捷命令库')).toBeVisible()
  await page.getByPlaceholder('命令名称，如 重启 Nginx').fill('查看主机名')
  await page.getByPlaceholder('命令内容，如 systemctl reload nginx').fill('hostname')
  await page.getByRole('button', { name: '添加快捷命令' }).click()
  await expect(page.locator('.snip-item').filter({ hasText: '查看主机名' })).toBeVisible()
})

test('首页 IP 芯片过滤回环地址，悬停展开下拉列表并支持逐个复制', async ({ page }) => {
  await page.addInitScript(() => {
    const copied: string[] = []
    ;(window as unknown as { __copiedTexts: string[] }).__copiedTexts = copied
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: async (text: string) => {
          copied.push(text)
        },
      },
    })
  })
  await page.route('https://panel.test/entry/**', async (route) => {
    const path = new URL(route.request().url()).pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { name: 'admin', role: 'admin' } }
    if (path === 'api/tasks') data = []
    if (path === 'api/overview') {
      data = {
        time: 1700000100,
        host: {
          hostname: 'prod-node-ip',
          os: 'Ubuntu 26.04.1 LTS',
          kernel: '6.8.0',
          arch: 'x86_64',
          cpu_model: 'AMD EPYC',
          cores: 4,
          uptime: 86400,
          boot_time: 1699913700,
          ips: ['127.0.0.1', '::1', '10.0.0.8', '192.168.1.8', '172.17.0.1'],
        },
        cpu: { usage: 10, cores: 4, model: 'AMD EPYC', load: [0.1, 0.1, 0.1], processes: 64 },
        mem: { total: 8 * 1024 ** 3, used: 2 * 1024 ** 3, available: 6 * 1024 ** 3, percent: 25, swap_total: 0, swap_used: 0 },
        disks: [],
        net: { up: 0, down: 0, interfaces: [] },
        io: { read: 0, write: 0 },
        counts: { sites: 0, sites_enabled: 0 },
        chart: { cpu: [], mem: [], net_in: [], net_out: [], t: [] },
      }
    }
    if (path === 'api/software') data = { tools: [] }
    if (path === 'api/certificates') data = []
    if (path === 'api/cron') data = []
    if (path === 'api/docker') data = { installed: false }
    if (path === 'api/security/overview') data = { firewall_enabled: false, high: 0 }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/')
  const chip = page.locator('.ip-chip')
  await expect(chip).toBeVisible()
  await expect(chip).toContainText('10.0.0.8')
  await expect(chip).toContainText('+2')
  await expect(chip).not.toContainText('127.0.0.1')

  await chip.hover()
  const dropdown = page.locator('.ip-dropdown')
  await expect(dropdown).toBeVisible()
  const items = dropdown.locator('.ip-dropdown-item')
  await expect(items).toHaveCount(3)
  await expect(dropdown).toContainText('10.0.0.8')
  await expect(dropdown).toContainText('192.168.1.8')
  await expect(dropdown).toContainText('172.17.0.1')
  await expect(dropdown).not.toContainText('127.0.0.1')

  const row2 = items.filter({ hasText: '192.168.1.8' })
  await row2.click()
  await expect(row2).toHaveClass(/copied/)
  await expect(page.getByText('已复制 IP：192.168.1.8')).toBeVisible()

  const row3 = items.filter({ hasText: '172.17.0.1' })
  await row3.click()
  await expect(row3).toHaveClass(/copied/)
  await expect(page.getByText('已复制 IP：172.17.0.1')).toBeVisible()

  const copiedTexts = await page.evaluate(() => (window as unknown as { __copiedTexts: string[] }).__copiedTexts)
  expect(copiedTexts).toEqual(['192.168.1.8', '172.17.0.1'])
})

test('顶栏检查更新按钮：已是最新、发现新版本与在线升级、不可自动更新与失败重试', async ({ page }) => {
  let checkCount = 0
  let applyCount = 0
  let statusPolls = 0
  let mode: 'current' | 'available' | 'manual' | 'error' = 'current'
  let currentVersion = '2.2.5'
  let releaseApply: (() => void) | null = null

  await page.route('https://panel.test/entry/**', async (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname.slice('/entry/'.length)
    if (serveDist(route, path)) return
    if (path === 'api/panel/update') {
      checkCount += 1
      if (mode === 'error') {
        await route.fulfill({ status: 502, json: { ok: false, error: '检查更新失败：网络超时' } })
        return
      }
      const hasUpdate = mode !== 'current'
      const data = {
        current: currentVersion,
        latest: hasUpdate ? '2.3.0' : currentVersion,
        has_update: hasUpdate,
        size: 12 * 1024 * 1024,
        sha256: 'a'.repeat(64),
        release_url: `https://cnb.cool/runner_action/wushang-agent/-/releases/tag/v${hasUpdate ? '2.3.0' : currentVersion}`,
        can_upgrade: mode !== 'manual',
        upgrade_hint: mode === 'manual' ? '当前并非标准安装路径，请手动更新' : '',
        checked_at: 1700000100,
      }
      await route.fulfill({ json: { ok: true, data } })
      return
    }
    if (path === 'api/panel/update/apply') {
      applyCount += 1
      await new Promise<void>((resolve) => {
        releaseApply = resolve
      })
      await route.fulfill({ json: { ok: true, data: { started: true, up_to_date: false, current: currentVersion, target: '2.3.0' } } })
      return
    }
    let data: unknown = {}
    if (path === 'api/auth/status') {
      if (applyCount > 0) {
        statusPolls += 1
        if (statusPolls >= 2) currentVersion = '2.3.0'
      }
      data = { logged_in: true, panel_name: 'Wushang 测试面板', version: currentVersion, user: { name: 'admin', role: 'admin' } }
    }
    if (path === 'api/tasks') data = []
    if (path === 'api/overview') {
      data = {
        host: { hostname: 'h1', os: 'Linux', cores: 2, uptime: 100, ips: [] },
        cpu: { usage: 10, cores: 2, load: [0.1, 0.1, 0.1] },
        mem: { total: 1000, used: 200, percent: 20 },
        disks: [],
        net: { up: 0, down: 0, interfaces: [] },
        io: { read: 0, write: 0 },
        counts: { sites: 0, sites_enabled: 0 },
        chart: { cpu: [], mem: [], net_in: [], net_out: [], t: [] },
      }
    }
    await route.fulfill({ json: { ok: true, data } })
  })

  await page.goto('https://panel.test/entry/#/')
  // 初始加载不自动请求检查更新接口
  expect(checkCount).toBe(0)

  const trigger = page.locator('.update-trigger')
  await expect(trigger).toBeVisible()
  await expect(trigger).toContainText('检查更新')

  // 1) 已是最新
  await trigger.click()
  const modal = page.locator('.n-modal').filter({ hasText: '面板更新' })
  await expect(modal).toBeVisible()
  await expect(modal).toContainText('当前已是最新版本，无需更新。')
  await expect(modal.getByRole('button', { name: '立即更新' })).toHaveCount(0)
  await modal.getByRole('button', { name: '关闭' }).click()
  await expect(modal).toBeHidden()
  expect(checkCount).toBe(1)

  // 2) 检查失败并支持重试
  mode = 'error'
  await trigger.click()
  await expect(modal).toContainText('检查更新失败：网络超时')
  await expect(modal.getByRole('button', { name: '重试' })).toBeVisible()
  mode = 'manual'
  await modal.getByRole('button', { name: '重试' }).click()

  // 3) 发现新版本但不可自动更新
  await expect(modal).toContainText('发现新版本')
  await expect(modal).toContainText('当前并非标准安装路径，请手动更新')
  await expect(modal.getByRole('button', { name: '立即更新' })).toHaveCount(0)
  await modal.getByRole('button', { name: '关闭' }).click()
  await expect(trigger).toContainText('新版本 v2.3.0')
  await expect(trigger).toHaveClass(/has-update/)

  // 4) 可自动更新并确认升级：点击确认更新后气泡确认框必须立即关闭
  mode = 'available'
  await trigger.click()
  await expect(modal).toContainText('v2.3.0')
  await modal.getByRole('button', { name: '立即更新' }).click()
  await expect(page.getByText(/确认将面板从/)).toBeVisible()
  await page.getByRole('button', { name: '确认更新' }).click()
  await expect.poll(() => applyCount).toBe(1)
  await expect(page.getByText(/确认将面板从/)).toBeHidden()
  await expect(modal).toContainText('正在下载并校验 v2.3.0 更新包')
  releaseApply?.()
  await expect(modal).toContainText('更新已启动，正在等待面板重启并恢复连接…')
  await expect(page.getByText('面板已更新至 v2.3.0，即将刷新页面')).toBeVisible({ timeout: 10000 })
  await expect.poll(() => currentVersion, { timeout: 10000 }).toBe('2.3.0')
})

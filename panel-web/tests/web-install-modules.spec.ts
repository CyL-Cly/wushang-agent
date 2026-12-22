import { expect, test } from '@playwright/test'
import { resolve } from 'node:path'

test.use({ channel: process.env.PLAYWRIGHT_CHANNEL })

const catalog = {
  modules: [
    { id: 'http_ssl', name: 'SSL/TLS', flag: '--with-http_ssl_module', desc: 'HTTPS 站点与证书部署必需' },
    { id: 'stream', name: 'Stream', flag: '--with-stream --with-stream_ssl_module', desc: 'TCP/UDP 转发与四层代理' },
    { id: 'auth_request', name: '鉴权子请求', flag: '--with-http_auth_request_module', desc: '后端鉴权' },
  ],
  addons: [
    { id: 'brotli', name: 'Brotli 压缩', desc: 'ngx_brotli：Google Brotli 压缩', servers: ['nginx', 'openresty'] },
    { id: 'vts', name: '流量统计 VTS', desc: 'nginx-module-vts：按虚拟主机统计流量', servers: ['nginx', 'openresty'] },
    { id: 'echo', name: 'Echo 模块', desc: 'echo 指令（OpenResty 已内置）', servers: ['nginx'] },
  ],
  addon_defaults: { openresty: [], nginx: ['echo'] },
  module_defaults: { openresty: ['http_ssl', 'stream', 'auth_request'], nginx: ['http_ssl', 'stream'] },
  defaults: ['http_ssl', 'stream'],
}

test('Web 服务器与软件商店的编译安装可选择常用模块并添加自定义模块', async ({ page }) => {
  const wsInstalls: Record<string, unknown>[] = []
  const swInstalls: Record<string, unknown>[] = []
  const versions = (id: string) => ({
    id,
    installed: false,
    current: '',
    previous: '',
    stored: [] as unknown[],
    upstream: id === 'openresty' ? ['1.27.1.2', '1.25.3.2'] : ['1.28.0', '1.26.3'],
    latest: id === 'openresty' ? '1.27.1.2' : '1.28.0',
  })
  await page.route('https://panel.test/entry/**', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    const path = url.pathname.slice('/entry/'.length)
    if (!path || /^assets\/[\w.-]+$/.test(path)) {
      return route.fulfill({ path: resolve('dist', path || 'index.html') })
    }
    let data: unknown = {}
    if (path === 'api/auth/status') data = { logged_in: true, user: { username: 'admin', role: 'admin' } }
    if (path === 'api/webserver') data = { id: 'openresty', installed: false }
    if (path === 'api/webserver/status') data = { id: url.searchParams.get('id'), installed: false, running: false }
    if (path === 'api/webserver/versions') data = versions(url.searchParams.get('id') || 'openresty')
    if (path === 'api/webserver/modules') data = catalog
    if (path === 'api/webserver/install' && request.method() === 'POST') {
      wsInstalls.push(request.postDataJSON())
      data = { id: 101, name: '编译安装 OpenResty', state: 'running' }
    }
    if (path === 'api/settings') data = { webserver: 'auto' }
    if (path === 'api/software') {
      data = {
        openresty: { installed: false, version: '' },
        nginx: { installed: false, version: '' },
        redis: { installed: false, version: '', running: false },
        docker: { installed: false, version: '', running: false },
        nodejs: { installed: false, version: '', versions: [] },
        tools: [],
      }
    }
    if (path === 'api/software/store') data = { host_arch: 'amd64', sources: [], apps: [] }
    if (path === 'api/software/install' && request.method() === 'POST') {
      swInstalls.push(request.postDataJSON())
      data = { id: 102, name: '编译安装 OpenResty', state: 'running' }
    }
    if (path === 'api/tasks') data = []
    await route.fulfill({ json: { ok: true, data } })
  })

  // Web 服务器 → 版本管理：OpenResty 只列出可额外编译的常用扩展，已内置的 Echo 不出现。
  await page.goto('https://panel.test/entry/#/sites/webserver')
  await expect(page.getByText('常用扩展模块（OpenResty）')).toBeVisible()
  await expect(page.getByText('Brotli 压缩', { exact: true })).toBeVisible()
  await expect(page.getByText('Echo 模块', { exact: true })).toHaveCount(0)
  await page.getByText('Brotli 压缩', { exact: true }).click()
  await page
    .getByPlaceholder('每行一个：服务器上的源码目录绝对路径，例如 /root/nginx-http-concat；或 .tar.gz / .tgz / .zip 下载地址')
    .fill('/opt/nginx-mod-cache-purge\nhttps://example.com/mods/foo-1.0.tar.gz')
  await page.getByRole('button', { name: '编译安装并启用' }).click()
  await expect.poll(() => wsInstalls.length).toBe(1)
  expect(wsInstalls[0]).toMatchObject({
    id: 'openresty',
    version: '1.27.1.2',
    modules: catalog.module_defaults.openresty,
    addons: ['brotli'],
    custom_modules: ['/opt/nginx-mod-cache-purge', 'https://example.com/mods/foo-1.0.tar.gz'],
  })
  // 安装后会自动打开任务中心，等待抽屉出现后关闭再继续操作。
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()

  // 切到 Nginx：默认勾选内置的 echo，常用扩展和自定义模块同样可用。
  await page.locator('.n-radio-group').getByText('Nginx', { exact: true }).click()
  await expect(page.getByText('常用扩展模块（Nginx）')).toBeVisible()
  await expect(page.getByText('Echo 模块', { exact: true })).toBeVisible()
  await page.getByText('流量统计 VTS', { exact: true }).click()
  await page.getByRole('button', { name: '编译安装并启用' }).click()
  await expect.poll(() => wsInstalls.length).toBe(2)
  expect(wsInstalls[1]).toMatchObject({
    id: 'nginx',
    modules: catalog.module_defaults.nginx,
    addons: ['echo', 'vts'],
    custom_modules: ['/opt/nginx-mod-cache-purge', 'https://example.com/mods/foo-1.0.tar.gz'],
  })
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()

  // 软件商店 → OpenResty 安装对话框：版本、常用扩展模块、编译模块、添加模块。
  await page.goto('https://panel.test/entry/#/software')
  const card = page.locator('.svc-grid .n-card', { hasText: 'OpenResty' })
  await card.getByRole('button', { name: '安装' }).click()
  await expect(page.getByText('常用扩展模块（OpenResty）')).toBeVisible()
  await expect(page.getByText('Echo 模块', { exact: true })).toHaveCount(0)
  await page.getByText('Brotli 压缩', { exact: true }).click()
  await page
    .getByPlaceholder('每行一个：服务器上的源码目录绝对路径，例如 /root/nginx-http-concat；或 .tar.gz / .tgz / .zip 下载地址')
    .fill('/opt/my-module')
  await page.getByRole('button', { name: '开始安装' }).click()
  await expect.poll(() => swInstalls.length).toBe(1)
  expect(swInstalls[0]).toMatchObject({
    id: 'openresty',
    version: '1.27.1.2',
    modules: catalog.module_defaults.openresty,
    addons: ['brotli'],
    custom_modules: ['/opt/my-module'],
  })
})

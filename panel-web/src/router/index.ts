import { createRouter, createWebHashHistory, type RouteRecordRaw } from 'vue-router'
import { useAuthStore } from '../stores/auth'

const routes: RouteRecordRaw[] = [
  {
    path: '/login',
    name: 'login',
    component: () => import('../views/LoginView.vue'),
    meta: { public: true, title: '登录' },
  },
  {
    path: '/',
    component: () => import('../layouts/MainLayout.vue'),
    children: [
      {
        path: '',
        name: 'dashboard',
        component: () => import('../views/DashboardView.vue'),
        meta: { title: '首页' },
      },
      {
        path: 'terminal',
        name: 'terminal',
        component: () => import('../views/TerminalView.vue'),
        meta: { title: '终端' },
      },
      {
        path: 'tasks',
        name: 'tasks',
        component: () => import('../views/TaskCenterView.vue'),
        meta: { title: '后台任务' },
      },
      {
        path: 'sites',
        name: 'sites',
        component: () => import('../views/sites/SitesView.vue'),
        meta: { title: '全部网站' },
      },
      {
        path: 'sites/webserver',
        name: 'webserver',
        component: () => import('../views/sites/WebServerView.vue'),
        meta: { title: 'Web 服务器' },
      },
      {
        path: 'domains/zones',
        name: 'dns-zones',
        component: () => import('../views/dns/DnsZonesView.vue'),
        meta: { title: '域名列表' },
      },
      {
        path: 'domains/accounts',
        name: 'dns-accounts',
        component: () => import('../views/dns/DnsAccountsView.vue'),
        meta: { title: 'DNS 账号' },
      },
      {
        path: 'domains/records',
        name: 'dns-records',
        component: () => import('../views/dns/DnsRecordsView.vue'),
        meta: { title: 'DNS 解析' },
      },
      {
        path: 'domains/ddns',
        name: 'dns-ddns',
        component: () => import('../views/dns/DdnsView.vue'),
        meta: { title: 'DDNS' },
      },
      {
        path: 'domains/health',
        name: 'dns-health',
        component: () => import('../views/dns/DnsHealthView.vue'),
        meta: { title: '解析监控' },
      },
      {
        path: 'domains/failover',
        name: 'dns-failover',
        component: () => import('../views/dns/FailoverView.vue'),
        meta: { title: '故障切换' },
      },
      {
        path: 'ssl/certificates',
        name: 'ssl-certificates',
        component: () => import('../views/ssl/CertificatesView.vue'),
        meta: { title: '证书列表' },
      },
      {
        path: 'files',
        name: 'files',
        component: () => import('../views/files/FilesView.vue'),
        meta: { title: '文件' },
      },
      {
        path: 'docker',
        name: 'docker',
        component: () => import('../views/docker/DockerView.vue'),
        meta: { title: 'Docker' },
      },
      {
        path: 'monitor',
        name: 'monitor',
        component: () => import('../views/monitor/MonitorView.vue'),
        meta: { title: '监控' },
      },
      {
        path: 'security',
        name: 'security',
        component: () => import('../views/security/SecurityView.vue'),
        meta: { title: '安全' },
      },
      {
        path: 'waf',
        name: 'waf',
        component: () => import('../views/waf/WafView.vue'),
        meta: { title: 'WAF' },
      },
      {
        path: 'logs',
        name: 'logs',
        component: () => import('../views/logs/LogsView.vue'),
        meta: { title: '日志' },
      },
      {
        path: 'cron',
        name: 'cron',
        component: () => import('../views/cron/CronView.vue'),
        meta: { title: '计划任务' },
      },
      {
        path: 'backup',
        name: 'backup',
        component: () => import('../views/backup/BackupView.vue'),
        meta: { title: '备份恢复' },
      },
      {
        path: 'software',
        name: 'software',
        component: () => import('../views/software/SoftwareView.vue'),
        meta: { title: '软件商店' },
      },
      {
        path: 'frps',
        name: 'frps',
        component: () => import('../views/frps/FrpsView.vue'),
        meta: { title: 'FRPS 内网穿透' },
      },
      {
        path: 'services',
        name: 'services',
        component: () => import('../views/services/ServicesView.vue'),
        meta: { title: '系统服务' },
      },
      {
        path: 'accounts',
        name: 'accounts',
        component: () => import('../views/accounts/AccountsView.vue'),
        meta: { title: '账号管理' },
      },
      {
        path: 'settings',
        name: 'settings',
        component: () => import('../views/settings/SettingsView.vue'),
        meta: { title: '设置' },
      },
    ],
  },
  { path: '/:pathMatch(.*)*', redirect: '/' },
]

// Hash 路由：深层刷新不会触发服务器路径解析，静态资源相对路径在任何入口前缀下都成立。
export const router = createRouter({
  history: createWebHashHistory(),
  routes,
})

router.beforeEach(async (to) => {
  const auth = useAuthStore()
  await auth.init()
  if (to.meta.public) {
    if (auth.loggedIn) return { path: '/' }
    return true
  }
  if (!auth.loggedIn) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }
  if (!auth.isAdmin && to.name !== 'dashboard' && to.name !== 'monitor') return { name: 'dashboard' }
  return true
})

router.afterEach((to) => {
  const auth = useAuthStore()
  const title = (to.meta.title as string) || ''
  document.title = title ? `${title} · ${auth.panelName}` : auth.panelName
})
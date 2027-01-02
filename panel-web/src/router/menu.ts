export interface MenuItem {
  key: string
  label: string
  path?: string
  icon?: string
  group?: string
  children?: MenuItem[]
  keywords?: string
  // 低频/当前无规则的功能仍完整保留入口，仅做渐进式弱化和计数角标提示。
  idle?: boolean
}

export interface MenuTrailItem {
  label: string
  path?: string
  parentKey?: string
}

// 菜单仅包含已经具备真实后端能力的页面，新增模块在对应阶段接入。
export const menuItems: MenuItem[] = [
  { key: 'dashboard', label: '首页', path: '/', icon: 'dashboard', group: '核心运维', keywords: 'home overview 概览 监控' },
  { key: 'monitor', label: '监控', path: '/monitor', icon: 'monitor', group: '核心运维', keywords: 'cpu 内存 网络 磁盘 进程 历史' },
  { key: 'files', label: '文件', path: '/files', icon: 'files', group: '核心运维', keywords: 'file 文件管理 上传 下载 编辑 压缩' },
  { key: 'terminal', label: '终端', path: '/terminal', icon: 'terminal', group: '核心运维', keywords: 'shell ssh 命令行' },

  {
    key: 'sites',
    label: '网站',
    icon: 'site',
    group: '网站与域名',
    keywords: 'site website 网站 建站',
    children: [
      { key: 'site-list', label: '全部网站', path: '/sites', keywords: '静态 反向代理 域名绑定' },
      { key: 'webserver', label: 'Web 服务器', path: '/sites/webserver', keywords: 'nginx openresty 主配置 重载' },
    ],
  },
  {
    key: 'ssl',
    label: 'SSL 证书',
    path: '/ssl/certificates',
    icon: 'cert',
    group: '网站与域名',
    keywords: 'ssl tls certificate 证书 https acme letsencrypt 续期 部署',
  },
  {
    key: 'domains',
    label: '域名',
    icon: 'globe',
    group: '网站与域名',
    keywords: 'domain dns 域名 解析',
    children: [
      { key: 'zones', label: '域名列表', path: '/domains/zones', keywords: 'zone 托管域名' },
      { key: 'records', label: 'DNS 解析', path: '/domains/records', keywords: 'record A CNAME TXT 解析记录' },
      { key: 'accounts', label: 'DNS 账号', path: '/domains/accounts', keywords: 'account token 密钥 cloudflare 阿里云 腾讯云 华为云' },
      { key: 'ddns', label: 'DDNS', path: '/domains/ddns', idle: true, keywords: 'dynamic ip 动态解析' },
      { key: 'health', label: '解析监控', path: '/domains/health', idle: true, keywords: 'health check 健康检查' },
      { key: 'failover', label: '故障切换', path: '/domains/failover', idle: true, keywords: 'failover 主备 切换' },
    ],
  },
  { key: 'frps', label: 'FRPS 管理', path: '/frps', icon: 'globe', group: '网站与域名', keywords: 'frp frps 内网穿透 反向代理 隧道' },
  { key: 'waf', label: 'WAF', path: '/waf', icon: 'waf', group: '网站与域名', keywords: 'waf 防护 拦截 cc 规则' },

  { key: 'software', label: '软件商店', path: '/software', icon: 'software', group: '系统与自动化', keywords: 'software 安装 升级 nginx openresty redis node docker codexrm 应用商店 商店源' },
  { key: 'docker', label: 'Docker', path: '/docker', icon: 'docker', group: '系统与自动化', keywords: 'container 容器 镜像 compose 卷 网络' },
  { key: 'logs', label: '日志', path: '/logs', icon: 'logs', group: '系统与自动化', keywords: 'log 日志 访问 错误 审计' },
  { key: 'security', label: '安全', path: '/security', icon: 'security', group: '系统与自动化', keywords: 'firewall 防火墙 ssh fail2ban 扫描' },
  { key: 'services', label: '系统服务', path: '/services', icon: 'services', group: '系统与自动化', keywords: 'systemd 服务 启动 停止 自启' },
  { key: 'cron', label: '计划任务', path: '/cron', icon: 'cron', idle: true, keywords: 'cron 定时 计划任务 脚本' },
  { key: 'backup', label: '备份恢复', path: '/backup', icon: 'backup', idle: true, keywords: 'backup 备份 恢复 下载' },

  { key: 'tasks', label: '后台任务', path: '/tasks', icon: 'tasks', group: '面板管理', keywords: 'task 队列 进度' },
  { key: 'accounts', label: '账号管理', path: '/accounts', icon: 'accounts', group: '面板管理', keywords: 'user 账号 会话 登录 密码' },
  { key: 'settings', label: '设置', path: '/settings', icon: 'settings', group: '面板管理', keywords: 'setting 设置 端口 https 入口 邮件' },
]

export interface SearchEntry {
  title: string
  subtitle: string
  path?: string
  keywords?: string
}

export function flattenMenu(items: MenuItem[] = menuItems, parents: string[] = []): SearchEntry[] {
  const out: SearchEntry[] = []
  for (const it of items) {
    const trail = [...parents, it.label].join(' / ')
    if (it.path) {
      out.push({ title: it.label, subtitle: parents.length ? trail : '页面', path: it.path, keywords: it.keywords })
    }
    if (it.children) out.push(...flattenMenu(it.children, [...parents, it.label]))
  }
  return out
}

export function findMenuTrail(path: string, items: MenuItem[] = menuItems, parents: MenuTrailItem[] = []): MenuTrailItem[] {
  for (const it of items) {
    if (it.path === path) {
      return [...parents, { label: it.label, path: it.path }]
    }
    if (it.children) {
      const found = findMenuTrail(path, it.children, [...parents, { label: it.label, parentKey: it.key }])
      if (found.length) return found
    }
  }
  return []
}

export function findMenuByPath(path: string, items: MenuItem[] = menuItems): MenuItem | null {
  for (const it of items) {
    if (it.path === path) return it
    if (it.children) {
      const found = findMenuByPath(path, it.children)
      if (found) return found
    }
  }
  return null
}

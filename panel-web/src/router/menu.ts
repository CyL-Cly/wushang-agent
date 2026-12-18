export interface MenuItem {
  key: string
  label: string
  path?: string
  icon?: string
  children?: MenuItem[]
  keywords?: string
}

// 菜单仅包含已经具备真实后端能力的页面，新增模块在对应阶段接入。
export const menuItems: MenuItem[] = [
  { key: 'dashboard', label: '首页', path: '/', icon: 'dashboard', keywords: 'home overview 概览 监控' },
  { key: 'terminal', label: '终端', path: '/terminal', icon: 'terminal', keywords: 'shell ssh 命令行' },
  { key: 'tasks', label: '后台任务', path: '/tasks', icon: 'tasks', keywords: 'task 队列 进度' },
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
<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterView, useRoute, useRouter } from 'vue-router'
import {
  NAvatar,
  NButton,
  NDrawer,
  NDrawerContent,
  NDropdown,
  NForm,
  NFormItem,
  NIcon,
  NInput,
  NMenu,
  NModal,
  NPopover,
  NTag,
  useDialog,
  useMessage,
  type MenuOption,
} from 'naive-ui'
import {
  Activity,
  Archive,
  ArrowUpCircle,
  Bell,
  Boxes,
  CalendarClock,
  ChevronRight,
  Cog,
  Folder,
  Globe,
  KeyRound,
  LayoutDashboard,
  ListTodo,
  Loader2,
  LogOut,
  Menu as MenuIcon,
  Monitor,
  Moon,
  Package,
  Palette,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  ScrollText,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SquareTerminal,
  Sun,
  Users,
  X,
} from 'lucide-vue-next'
import { useAuthStore } from '../stores/auth'
import { ACCENT_PRESETS, useThemeStore, type AccentKey, type ThemeMode } from '../stores/theme'
import { useTaskStore } from '../stores/tasks'
import { api } from '../api'
import { backupApi, cronApi, dnsApi } from '../api/modules'
import { apiUrl, errorMessage, reportPresence } from '../api/client'
import { findMenuByPath, findMenuTrail, menuItems, type MenuItem } from '../router/menu'
import CommandPalette, { type PaletteAction } from '../components/CommandPalette.vue'
import UnsavedChangesModal from '../components/UnsavedChangesModal.vue'
import TaskDrawer from '../components/TaskDrawer.vue'
import UpdateModal from '../components/UpdateModal.vue'

const auth = useAuthStore()
const theme = useThemeStore()
const tasks = useTaskStore()
const router = useRouter()
const route = useRoute()
const message = useMessage()
const dialog = useDialog()
const content = ref<HTMLElement | null>(null)

watch(() => route.path, () => content.value?.scrollTo(0, 0))

watch(() => tasks.newSuccesses, (completed) => {
  if (!completed.length) return
  const first = completed[0]
  const name = first.name || '任务 #' + first.id
  const title = completed.length === 1 ? name : `${name} 等 ${completed.length} 个任务`
  const toast = message.success(() => h('div', { class: 'task-toast' }, [
    h('span', { title }, `任务成功 · ${title}`),
    h(NButton, {
      text: true, type: 'primary',
      onClick: () => {
        tasks.openTaskCenter(String(first.id))
        toast.destroy()
      },
    }, () => '查看任务'),
  ]), { duration: 10000, closable: true })
})

const COLLAPSE_KEY = 'wushang.sider.collapsed'
const TABS_KEY = 'wushang.open.tabs'
const collapsed = ref(localStorage.getItem(COLLAPSE_KEY) === '1')
const isMobile = ref(typeof window !== 'undefined' ? window.innerWidth < 900 : false)
const mobileNav = ref(false)
const paletteOpen = ref(false)
const updateOpen = ref(false)
const updateChecking = ref(false)
const updateBadge = ref<{ hasUpdate: boolean; latest: string } | null>(null)
const pwdOpen = ref(false)
const pwdSaving = ref(false)
const pwdForm = ref({ old: '', next: '', confirm: '' })
const pwdError = ref('')
const expandedKeys = ref<string[]>([])

interface OpenTab {
  path: string
  title: string
}

function loadInitialTabs(): OpenTab[] {
  const home: OpenTab = { path: '/', title: '首页' }
  try {
    const raw = sessionStorage.getItem(TABS_KEY)
    if (!raw) return [home]
    const parsed = JSON.parse(raw) as OpenTab[]
    if (!Array.isArray(parsed)) return [home]
    const valid = parsed.filter((t) => t && typeof t.path === 'string' && typeof t.title === 'string')
    if (!valid.some((t) => t.path === '/')) valid.unshift(home)
    return valid.slice(0, 10)
  } catch {
    return [home]
  }
}

const openTabs = ref<OpenTab[]>(loadInitialTabs().filter(tab => auth.isAdmin || ['/', '/monitor'].includes(tab.path)))

function saveTabs() {
  try {
    sessionStorage.setItem(TABS_KEY, JSON.stringify(openTabs.value))
  } catch {
    // ignore
  }
}

function ensureTab(path: string) {
  if (!path || path === '/login') return
  const menuItem = findMenuByPath(path)
  const title = menuItem?.label || (route.meta.title as string) || '页面'
  if (openTabs.value.some((t) => t.path === path)) return
  if (path === '/') {
    openTabs.value.unshift({ path: '/', title: '首页' })
  } else {
    openTabs.value.push({ path, title })
    while (openTabs.value.length > 10) {
      const idx = openTabs.value.findIndex((t) => t.path !== '/' && t.path !== path)
      if (idx >= 0) openTabs.value.splice(idx, 1)
      else break
    }
  }
  saveTabs()
}

async function closeTab(path: string) {
  if (path === '/') return
  const idx = openTabs.value.findIndex((t) => t.path === path)
  if (idx < 0) return
  if (route.path === path) {
    const next = openTabs.value[idx - 1] ?? openTabs.value[idx + 1]
    if (await router.push(next?.path ?? '/')) return
  }
  openTabs.value = openTabs.value.filter((tab) => tab.path !== path)
  saveTabs()
}

function closeOtherTabs() {
  const current = openTabs.value.find((t) => t.path === route.path)
  openTabs.value = [{ path: '/', title: '首页' }]
  if (current && current.path !== '/') openTabs.value.push(current)
  saveTabs()
}

const iconMap: Record<string, unknown> = {
  dashboard: LayoutDashboard,
  site: Server,
  globe: Globe,
  cert: ShieldCheck,
  terminal: SquareTerminal,
  tasks: ListTodo,
  files: Folder,
  docker: Boxes,
  monitor: Activity,
  security: Shield,
  waf: ShieldAlert,
  logs: ScrollText,
  cron: CalendarClock,
  backup: Archive,
  software: Package,
  services: Cog,
  accounts: Users,
  settings: Settings,
}

// 生产库中规则数为 0 的低频模块：保留全部入口，仅用弱化样式和轻量计数角标渐进呈现。
const USAGE_BADGE_KEYS = new Set(['ddns', 'health', 'failover', 'cron', 'backup'])
const navUsage = ref<Record<string, number>>({
  ddns: 0,
  health: 0,
  failover: 0,
  cron: 0,
  backup: 0,
})

function isUsageTracked(key: string): boolean {
  return USAGE_BADGE_KEYS.has(key)
}

function isIdleMenuItem(it: MenuItem): boolean {
  return isUsageTracked(it.key) && Number(navUsage.value[it.key] ?? 0) === 0
}

function buildLeafLabel(it: MenuItem) {
  if (!isUsageTracked(it.key)) return it.label
  return () => {
    const count = Number(navUsage.value[it.key] ?? 0)
    const idle = count === 0
    return h(
      'div',
      {
        class: 'nav-leaf-label-wrap',
        'data-nav-key': it.key,
        title: idle ? '当前未配置规则，点击仍可正常使用该功能' : `当前共 ${count} 项`,
      },
      [
        h('span', { class: ['nav-leaf-text', { 'is-idle': idle }] }, it.label),
        h('span', { class: ['nav-count-badge', { 'is-zero': idle }], 'data-count': String(count) }, String(count)),
      ],
    )
  }
}

function buildMenuOption(it: MenuItem): MenuOption {
  let children: MenuOption[] | undefined
  if (it.children) {
    children = []
    const hasActive = it.children.some((c) => !isIdleMenuItem(c))
    let insertedIdleDivider = false
    for (const child of it.children) {
      if (hasActive && !insertedIdleDivider && isIdleMenuItem(child)) {
        children.push({ type: 'divider', key: `nav-divider:${it.key}` })
        insertedIdleDivider = true
      }
      children.push(buildMenuOption(child))
    }
  }
  return {
    key: it.path || it.key,
    label: buildLeafLabel(it),
    icon: it.icon && iconMap[it.icon] ? () => h(NIcon, { component: iconMap[it.icon!] as never }) : undefined,
    children,
  }
}

async function loadNavUsage() {
  if (!auth.isAdmin) return
  const [ddnsRes, failoverRes, cronRes, backupRes] = await Promise.allSettled([
    dnsApi.ddns(),
    dnsApi.failover(),
    cronApi.list(),
    backupApi.list(),
  ])
  const next = { ...navUsage.value }
  if (ddnsRes.status === 'fulfilled' && Array.isArray(ddnsRes.value?.rules)) {
    next.ddns = ddnsRes.value.rules.length
  }
  if (failoverRes.status === 'fulfilled' && Array.isArray(failoverRes.value?.rules)) {
    const n = failoverRes.value.rules.length
    next.failover = n
    // 解析监控统计的是故障切换策略的健康检查记录；无策略时两者同为空闲。
    next.health = n
  }
  if (cronRes.status === 'fulfilled' && Array.isArray(cronRes.value)) {
    next.cron = cronRes.value.length
  }
  if (backupRes.status === 'fulfilled' && Array.isArray(backupRes.value)) {
    next.backup = backupRes.value.length
  }
  navUsage.value = next
}

let navUsageTimer: number | null = null
function scheduleNavUsageRefresh(delay = 900) {
  if (!auth.isAdmin) return
  if (navUsageTimer !== null) window.clearTimeout(navUsageTimer)
  navUsageTimer = window.setTimeout(() => {
    navUsageTimer = null
    void loadNavUsage()
  }, delay)
}

const visibleMenu = computed(() => auth.isAdmin ? menuItems : menuItems.filter(item => ['dashboard', 'monitor'].includes(item.key)))
const desktopMenuOptions = computed<MenuOption[]>(() => {
  if (collapsed.value) {
    return visibleMenu.value.map(buildMenuOption)
  }
  const groups: Array<{ name: string; items: MenuItem[] }> = []
  for (const it of visibleMenu.value) {
    const g = it.group || '其他'
    let bucket = groups.find((x) => x.name === g)
    if (!bucket) {
      bucket = { name: g, items: [] }
      groups.push(bucket)
    }
    bucket.items.push(it)
  }
  return groups.map((g) => ({
    type: 'group',
    label: g.name,
    key: `group:${g.name}`,
    children: g.items.map(buildMenuOption),
  }))
})

const mobileMenuOptions = computed<MenuOption[]>(() => visibleMenu.value.map(buildMenuOption))
const activeKey = computed(() => route.path)
const trail = computed(() => {
  const found = findMenuTrail(route.path)
  if (found.length) return found
  const title = (route.meta.title as string) || ''
  return title ? [{ label: title }] : []
})

function syncExpandedForPath(path: string) {
  const found = findMenuTrail(path)
  const next = new Set(expandedKeys.value)
  for (const item of found) {
    if (item.parentKey) next.add(item.parentKey)
  }
  expandedKeys.value = Array.from(next)
}

const USAGE_ROUTE_PREFIXES = ['/domains/ddns', '/domains/failover', '/domains/health', '/cron', '/backup']

watch(
  () => route.path,
  (p, prev) => {
    mobileNav.value = false
    syncExpandedForPath(p)
    ensureTab(p)
    if (prev && prev !== p && USAGE_ROUTE_PREFIXES.some((prefix) => prev.startsWith(prefix))) {
      scheduleNavUsageRefresh(1200)
    }
  },
  { immediate: true },
)

watch(collapsed, (v) => {
  try {
    localStorage.setItem(COLLAPSE_KEY, v ? '1' : '0')
  } catch {
    // ignore
  }
})

function onResize() {
  isMobile.value = window.innerWidth < 900
  if (!isMobile.value) mobileNav.value = false
}

function navigate(key: string) {
  mobileNav.value = false
  if (key.startsWith('/') && key !== route.path) void router.push(key)
}

function refreshCurrent() {
  window.dispatchEvent(new CustomEvent('ws:refresh'))
}

// ---- 主题与配色 ----
const themeModeItems: Array<{ label: string; key: ThemeMode; icon: unknown }> = [
  { label: '明亮', key: 'light', icon: Sun },
  { label: '深色', key: 'dark', icon: Moon },
  { label: '跟随系统', key: 'system', icon: Monitor },
]
const themeIcon = computed(() => (theme.mode === 'system' ? Monitor : theme.isDark ? Moon : Sun))

// ---- 用户菜单 ----
function onUserMenu(key: string) {
  if (key === 'settings') {
    void router.push('/settings')
  } else if (key === 'password') {
    pwdForm.value = { old: '', next: '', confirm: '' }
    pwdError.value = ''
    pwdOpen.value = true
  } else if (key === 'logout') {
    dialog.warning({
      title: '退出登录',
      content: '确定要退出当前面板会话吗？',
      positiveText: '退出',
      negativeText: '取消',
      onPositiveClick: async () => {
        await auth.logout()
        await router.replace('/login')
      },
    })
  }
}

const userOptions = computed(() => [
  { label: '面板设置', key: 'settings', icon: () => h(NIcon, { component: Settings }) },
  { label: '修改密码', key: 'password', icon: () => h(NIcon, { component: KeyRound }) },
  { type: 'divider', key: 'd1' },
  { label: '退出登录', key: 'logout', icon: () => h(NIcon, { component: LogOut }) },
].filter(item => auth.isAdmin || item.key !== 'settings'))

const roleLabel = computed(() =>
  auth.isAdmin ? '管理员' : auth.user?.role === 'readonly' || auth.user?.role === 'viewer' ? '只读用户' : auth.user?.role || '',
)

// ---- 修改密码 ----
async function savePassword() {
  pwdError.value = ''
  const { old: o, next: n, confirm: c } = pwdForm.value
  if (!o || !n) {
    pwdError.value = '请填写当前密码和新密码'
    return
  }
  if (n !== c) {
    pwdError.value = '两次输入的新密码不一致'
    return
  }
  if (n.length < 8) {
    pwdError.value = '新密码长度不能少于 8 位'
    return
  }
  if (n === o) {
    pwdError.value = '新密码不能与当前密码相同'
    return
  }
  pwdSaving.value = true
  try {
    await api.changePassword(o, n)
    pwdOpen.value = false
    pwdForm.value = { old: '', next: '', confirm: '' }
    message.success('密码已修改，其他会话已撤销')
    await auth.init(true)
  } catch (e) {
    pwdError.value = errorMessage(e)
  } finally {
    pwdSaving.value = false
  }
}

function cancelPasswordModal() {
  if (auth.mustChange) return
  pwdOpen.value = false
}

watch(
  () => auth.loaded && auth.loggedIn && auth.mustChange,
  (v) => {
    if (v && !pwdOpen.value) {
      pwdForm.value = { old: '', next: '', confirm: '' }
      pwdError.value = ''
      pwdOpen.value = true
    }
  },
  { immediate: true },
)

// ---- 全局搜索 ----
async function copyEntryUrl() {
  const url = window.location.origin + apiUrl('/')
  try {
    await navigator.clipboard.writeText(url)
    message.success('面板地址已复制')
  } catch {
    message.info(url)
  }
}

const paletteActions = computed<PaletteAction[]>(() => [
  { id: 'refresh', title: '刷新当前页面数据', subtitle: '操作', keywords: 'refresh reload', run: refreshCurrent },
  { id: 'dir-wwwroot', title: '打开目录：/www/wwwroot', subtitle: '常用目录', keywords: 'files wwwroot 网站目录', run: () => router.push({ path: '/files', query: { path: '/www/wwwroot' } }) },
  { id: 'dir-etc', title: '打开目录：/etc', subtitle: '常用目录', keywords: 'files etc 配置', run: () => router.push({ path: '/files', query: { path: '/etc' } }) },
  { id: 'dir-log', title: '打开目录：/var/log', subtitle: '常用目录', keywords: 'files log 日志目录', run: () => router.push({ path: '/files', query: { path: '/var/log' } }) },
  ...ACCENT_PRESETS.map((p) => ({
    id: `accent-${p.key}`,
    title: `主题配色：${p.name}`,
    subtitle: '外观',
    keywords: `accent color theme 配色 主题 ${p.name}`,
    run: () => theme.setAccent(p.key as AccentKey),
  })),
  { id: 'theme-light', title: '主题模式：明亮', subtitle: '外观', keywords: 'theme light 主题', run: () => theme.setMode('light' as ThemeMode) },
  { id: 'theme-dark', title: '主题模式：深色', subtitle: '外观', keywords: 'theme dark 主题', run: () => theme.setMode('dark' as ThemeMode) },
  { id: 'theme-system', title: '主题模式：跟随系统', subtitle: '外观', keywords: 'theme system 主题', run: () => theme.setMode('system' as ThemeMode) },
  { id: 'copy-url', title: '复制面板登录地址', subtitle: '操作', keywords: 'copy url entry 入口', run: copyEntryUrl },
  { id: 'check-update', title: '检查面板更新', subtitle: '操作', keywords: 'update upgrade version 检查更新 升级 版本', run: () => { updateOpen.value = true } },
  { id: 'open-tasks', title: '打开任务中心', subtitle: '操作', keywords: 'task 任务', run: () => tasks.openTaskCenter() },
  {
    id: 'password',
    title: '修改密码',
    subtitle: '操作',
    keywords: 'password 密码',
    run: () => {
      pwdForm.value = { old: '', next: '', confirm: '' }
      pwdError.value = ''
      pwdOpen.value = true
    },
  },
  {
    id: 'logout',
    title: '退出登录',
    subtitle: '操作',
    keywords: 'logout 退出',
    run: () => onUserMenu('logout'),
  },
])

function onGlobalKey(e: KeyboardEvent) {
  if (!auth.isAdmin) return
  if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
    e.preventDefault()
    paletteOpen.value = !paletteOpen.value
  }
}

function onVisibilityChange() {
  reportPresence(document.visibilityState === 'visible')
}

function onPageHide() {
  reportPresence(false)
}

onMounted(() => {
  window.addEventListener('keydown', onGlobalKey)
  window.addEventListener('resize', onResize)
  document.addEventListener('visibilitychange', onVisibilityChange)
  window.addEventListener('pagehide', onPageHide)
  reportPresence(document.visibilityState === 'visible')
  if (auth.isAdmin) {
    tasks.startPolling(4000)
    scheduleNavUsageRefresh(900)
  }
})

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onGlobalKey)
  window.removeEventListener('resize', onResize)
  document.removeEventListener('visibilitychange', onVisibilityChange)
  window.removeEventListener('pagehide', onPageHide)
  reportPresence(false)
  message.destroyAll()
  if (navUsageTimer !== null) window.clearTimeout(navUsageTimer)
  tasks.stopPolling()
})
</script>

<template>
  <div class="shell">
    <!-- 桌面端侧栏（宝塔经典深炭灰） -->
    <aside v-if="!isMobile" class="sider" :class="{ collapsed }">
      <div class="sider-brand" @click="router.push('/')">
        <img class="brand-logo" src="../assets/logo.svg" alt="" />
        <div v-if="!collapsed" class="brand-text">
          <div class="brand-name">{{ auth.panelName }}</div>
          <div class="brand-ver">
            <span class="ws-status-dot ok" />
            <span>v{{ auth.version || '-' }}</span>
          </div>
        </div>
      </div>
      <div class="sider-menu">
        <n-menu
          v-model:expanded-keys="expandedKeys"
          :value="activeKey"
          :options="desktopMenuOptions"
          :collapsed="collapsed"
          :collapsed-width="60"
          :collapsed-icon-size="18"
          :indent="18"
          :root-indent="16"
          @update:value="navigate"
        />
      </div>
      <div class="sider-foot" :class="{ center: collapsed }">
        <span v-if="!collapsed" class="foot-inner">
          <span class="ws-status-dot ok" />
          <span>服务运行正常</span>
        </span>
        <span v-else class="ws-status-dot ok" title="服务运行正常" />
      </div>
    </aside>

    <!-- 移动端抽屉菜单 -->
    <n-drawer v-model:show="mobileNav" placement="left" :width="240" display-directive="show">
      <n-drawer-content body-content-style="padding: 0" :native-scrollbar="false">
        <div class="sider-brand drawer-brand">
          <img class="brand-logo" src="../assets/logo.svg" alt="" />
          <div class="brand-text">
            <div class="brand-name">{{ auth.panelName }}</div>
            <div class="brand-ver">
              <span class="ws-status-dot ok" />
              <span>v{{ auth.version || '-' }}</span>
            </div>
          </div>
        </div>
        <n-menu v-model:expanded-keys="expandedKeys" :value="activeKey" :options="mobileMenuOptions" @update:value="navigate" />
      </n-drawer-content>
    </n-drawer>

    <div class="main">
      <header class="topbar">
        <div class="topbar-left">
          <n-button
            v-if="!isMobile"
            quaternary
            circle
            size="small"
            :title="collapsed ? '展开菜单' : '收起菜单'"
            @click="collapsed = !collapsed"
          >
            <template #icon>
              <n-icon :component="collapsed ? PanelLeftOpen : PanelLeftClose" :size="17" />
            </template>
          </n-button>
          <n-button v-else quaternary circle size="small" title="打开菜单" @click="mobileNav = true">
            <template #icon>
              <n-icon :component="MenuIcon" :size="18" />
            </template>
          </n-button>

          <nav class="topbar-crumb" aria-label="面包屑">
            <template v-for="(item, idx) in trail" :key="item.label + idx">
              <n-icon v-if="idx > 0" :component="ChevronRight" :size="14" class="crumb-sep" />
              <span class="crumb-label" :class="{ active: idx === trail.length - 1 }">{{ item.label }}</span>
            </template>
          </nav>

          <n-button quaternary circle size="small" title="刷新当前页面" @click="refreshCurrent">
            <template #icon>
              <n-icon :component="RefreshCw" :size="15" />
            </template>
          </n-button>
        </div>

        <div class="topbar-right">
          <template v-if="auth.isAdmin">
          <button class="search-trigger" title="全局搜索 (Ctrl+K)" @click="paletteOpen = true">
            <n-icon :component="Search" :size="15" />
            <span class="search-text">搜索页面或操作…</span>
            <kbd>Ctrl K</kbd>
          </button>

          <button
            class="update-trigger"
            :class="{ 'has-update': updateBadge?.hasUpdate }"
            title="检查面板更新"
            aria-label="检查更新"
            @click="updateOpen = true"
          >
            <n-icon
              :component="updateChecking ? Loader2 : ArrowUpCircle"
              :size="15"
              :class="{ 'task-spin': updateChecking }"
            />
            <span v-if="updateBadge?.hasUpdate && !updateChecking" class="update-dot" />
            <span class="update-text">{{
              updateChecking
                ? '检查中…'
                : updateBadge?.hasUpdate
                  ? '新版本 v' + updateBadge.latest
                  : '检查更新'
            }}</span>
          </button>

          <n-button quaternary circle size="small" title="本机终端" @click="navigate('/terminal')">
            <template #icon>
              <n-icon :component="SquareTerminal" :size="17" />
            </template>
          </n-button>

          <button
            v-if="tasks.activeCount > 0"
            class="task-pill"
            title="打开任务中心"
            @click="tasks.openTaskCenter()"
          >
            <n-icon :component="Loader2" :size="14" class="task-spin" />
            <span>{{ tasks.activeCount }} 个任务进行中</span>
          </button>
          <n-button v-else quaternary circle size="small" title="任务中心" @click="tasks.openTaskCenter()">
            <template #icon>
              <n-icon :component="Bell" :size="17" />
            </template>
          </n-button>
          </template>

          <n-popover trigger="click" placement="bottom-end" :width="220">
            <template #trigger>
              <n-button
                quaternary
                circle
                size="small"
                :title="'外观与配色（' + theme.palette.name + '）'"
              >
                <template #icon>
                  <n-icon :component="Palette" :size="17" />
                </template>
              </n-button>
            </template>
            <div class="theme-pop">
              <div class="theme-pop-title">主题模式</div>
              <div class="theme-mode-row">
                <button
                  v-for="m in themeModeItems"
                  :key="m.key"
                  class="theme-mode-btn"
                  :class="{ active: theme.mode === m.key }"
                  @click="theme.setMode(m.key)"
                >
                  <n-icon :component="m.icon as never" :size="14" />
                  <span>{{ m.label }}</span>
                </button>
              </div>
              <div class="theme-pop-title" style="margin-top: 12px">主题配色</div>
              <div class="accent-row">
                <button
                  v-for="p in ACCENT_PRESETS"
                  :key="p.key"
                  class="accent-dot"
                  :class="{ active: theme.accent === p.key }"
                  :style="{ background: p.primary }"
                  :title="p.name"
                  :aria-label="'切换配色：' + p.name"
                  @click="theme.setAccent(p.key)"
                >
                  <span v-if="theme.accent === p.key" class="accent-check">✓</span>
                </button>
              </div>
              <div class="accent-caption ws-muted">当前：{{ theme.palette.name }} · {{ theme.mode === 'system' ? '跟随系统' : theme.mode === 'dark' ? '深色' : '明亮' }}</div>
            </div>
          </n-popover>

          <n-button
            quaternary
            circle
            size="small"
            class="theme-quick-btn"
            :title="'主题：' + (theme.mode === 'system' ? '跟随系统' : theme.mode === 'dark' ? '深色' : '明亮')"
            @click="theme.setMode(theme.isDark ? 'light' : 'dark')"
          >
            <template #icon>
              <n-icon :component="themeIcon" :size="16" />
            </template>
          </n-button>

          <n-dropdown trigger="click" :options="userOptions" @select="onUserMenu">
            <button class="user-trigger">
              <n-avatar round :size="26" :color="theme.primary">{{ (auth.user?.name || '?').slice(0, 1).toUpperCase() }}</n-avatar>
              <span class="user-name">{{ auth.user?.name }}</span>
              <n-tag v-if="roleLabel" size="tiny" :bordered="false" :type="auth.isAdmin ? 'success' : 'default'">{{ roleLabel }}</n-tag>
            </button>
          </n-dropdown>
        </div>
      </header>

      <!-- 快捷页面多标签栏（桌面端） -->
      <div v-if="!isMobile" class="tab-bar">
        <div class="tab-scroll">
          <div
            v-for="t in openTabs"
            :key="t.path"
            class="page-tab"
            :class="{ active: t.path === route.path }"
            @click="navigate(t.path)"
            @auxclick.middle.prevent="closeTab(t.path)"
          >
            <span class="page-tab-dot" />
            <span class="page-tab-label">{{ t.title }}</span>
            <button v-if="t.path !== '/'" class="page-tab-close" :title="'关闭 ' + t.title" @click.stop="closeTab(t.path)">
              <n-icon :component="X" :size="12" />
            </button>
          </div>
        </div>
        <button v-if="openTabs.length > 2" class="tab-clear" title="关闭其他标签" @click="closeOtherTabs">
          关闭其他
        </button>
      </div>

      <main ref="content" class="content">
        <router-view />
      </main>
    </div>

    <UnsavedChangesModal />
    <CommandPalette v-if="auth.isAdmin" v-model:show="paletteOpen" :actions="paletteActions" />
    <TaskDrawer v-if="auth.isAdmin"
      :show="tasks.drawerOpen"
      @update:show="(v: boolean) => (v ? tasks.openTaskCenter() : tasks.closeTaskCenter())"
    />
    <UpdateModal v-if="auth.isAdmin"
      v-model:show="updateOpen"
      @checking="(v: boolean) => (updateChecking = v)"
      @checked="(info) => (updateBadge = info)"
    />

    <!-- 修改密码 / 首次登录强制改密 -->
    <n-modal
      :show="pwdOpen"
      preset="card"
      :title="auth.mustChange ? '首次登录：请修改初始密码' : '修改密码'"
      :style="{ width: 'min(440px, 94vw)' }"
      :mask-closable="false"
      :closable="!auth.mustChange"
      @update:show="(v: boolean) => { if (!v) cancelPasswordModal() }"
    >
      <div v-if="auth.mustChange" class="pwd-tip ws-muted">当前使用的是初始密码，为保障面板安全，请先设置新的登录密码。</div>
      <n-form label-placement="top" @submit.prevent="savePassword">
        <n-form-item label="当前密码">
          <n-input v-model:value="pwdForm.old" type="password" show-password-on="click" placeholder="请输入当前密码" autocomplete="current-password" />
        </n-form-item>
        <n-form-item label="新密码">
          <n-input v-model:value="pwdForm.next" type="password" show-password-on="click" placeholder="至少 8 位，建议包含大小写字母、数字和符号" autocomplete="new-password" />
        </n-form-item>
        <n-form-item label="确认新密码">
          <n-input v-model:value="pwdForm.confirm" type="password" show-password-on="click" placeholder="再次输入新密码" autocomplete="new-password" @keyup.enter="savePassword" />
        </n-form-item>
      </n-form>
      <div v-if="pwdError" class="pwd-error">{{ pwdError }}</div>
      <template #footer>
        <div class="pwd-foot">
          <n-button v-if="auth.mustChange" secondary @click="onUserMenu('logout')">退出登录</n-button>
          <div class="pwd-foot-right">
            <n-button v-if="!auth.mustChange" secondary @click="cancelPasswordModal">取消</n-button>
            <n-button type="primary" :loading="pwdSaving" @click="savePassword">保存新密码</n-button>
          </div>
        </div>
      </template>
    </n-modal>
  </div>
</template>

<style scoped>
.shell {
  display: flex;
  height: 100vh;
  height: 100dvh;
  overflow: hidden;
  background: var(--ws-bg);
}
.sider {
  width: 208px;
  flex: none;
  display: flex;
  flex-direction: column;
  height: 100%;
  max-height: 100vh;
  max-height: 100dvh;
  align-self: stretch;
  background: var(--ws-sidebar-bg);
  color: var(--ws-sidebar-text);
  transition: width 0.18s ease;
  overflow: hidden;
  border-right: 1px solid rgba(255, 255, 255, 0.04);
}
.sider.collapsed {
  width: 60px;
}
.sider-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 0 14px;
  cursor: pointer;
  border-bottom: 1px solid rgba(148, 163, 184, 0.14);
  height: 50px;
  flex: none;
}
.sider.collapsed .sider-brand {
  justify-content: center;
  padding: 0;
}
.sider-brand .brand-logo {
  width: 30px;
  height: 30px;
  flex: none;
}
.brand-text {
  min-width: 0;
}
.brand-name {
  font-weight: 700;
  font-size: 14px;
  color: #f8fafc;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 142px;
  line-height: 1.25;
}
.brand-ver {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  color: #94a3b8;
  line-height: 1.2;
  margin-top: 1px;
}
.sider-menu {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
  overscroll-behavior: contain;
  padding: 4px 0 10px;
}
.sider-foot {
  padding: 8px 14px;
  font-size: 11.5px;
  color: #8b9bb4;
  border-top: 1px solid rgba(148, 163, 184, 0.12);
  white-space: nowrap;
  flex: none;
  height: 34px;
  display: flex;
  align-items: center;
}
.sider-foot.center {
  justify-content: center;
  padding: 8px 0;
}
.foot-inner {
  display: inline-flex;
  align-items: center;
  gap: 7px;
}
.drawer-brand {
  background: var(--ws-sidebar-bg);
  color: var(--ws-sidebar-text);
}

/* 宝塔风格侧栏菜单覆盖 */
:deep(.sider .n-menu .n-menu-item-group .n-menu-item-group-title) {
  color: #64748b;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.04em;
  height: 26px;
  padding-left: 16px !important;
  margin-top: 4px;
}
:deep(.sider .n-menu .n-menu-item) {
  height: 36px;
  margin-top: 1px;
}
:deep(.sider .n-menu .n-menu-item-content) {
  color: var(--ws-sidebar-text);
  padding-right: 12px;
  position: relative;
}
:deep(.sider .n-menu .n-menu-item-content::before) {
  left: 6px;
  right: 6px;
  border-radius: 6px;
  background-color: transparent;
}
:deep(.sider .n-menu .n-menu-item-content:hover::before) {
  background-color: var(--ws-sidebar-hover);
}
:deep(.sider .n-menu .n-menu-item-content:hover .n-menu-item-content-header),
:deep(.sider .n-menu .n-menu-item-content:hover .n-menu-item-content__icon) {
  color: #f8fafc;
}
:deep(.sider .n-menu .n-menu-item-content-header) {
  color: var(--ws-sidebar-text);
  font-size: 13px;
}
:deep(.sider .n-menu .n-menu-item-content__icon) {
  color: #94a3b8;
}
:deep(.sider .n-menu .n-menu-item-content__arrow) {
  color: #7c8ca5;
}
:deep(.sider .n-menu .n-menu-item-content--selected::before) {
  background-color: rgba(255, 255, 255, 0.09) !important;
}
:deep(.sider .n-menu .n-menu-item-content--selected::after) {
  content: '';
  position: absolute;
  left: 0;
  top: 7px;
  bottom: 7px;
  width: 3px;
  border-radius: 0 3px 3px 0;
  background: var(--ws-primary);
}
:deep(.sider .n-menu .n-menu-item-content--selected .n-menu-item-content-header) {
  color: #ffffff !important;
  font-weight: 600;
}
:deep(.sider .n-menu .n-menu-item-content--selected .n-menu-item-content__icon) {
  color: var(--ws-primary) !important;
}
:deep(.sider .n-menu .n-menu-item-content--child-active .n-menu-item-content-header),
:deep(.sider .n-menu .n-menu-item-content--child-active .n-menu-item-content__icon) {
  color: #f1f5f9;
}
:deep(.nav-leaf-label-wrap) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  width: 100%;
  min-width: 0;
}
:deep(.nav-leaf-text) {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
:deep(.nav-leaf-text.is-idle) {
  color: rgba(148, 163, 184, 0.72);
}
:deep(.sider .n-menu-item-content:hover .nav-leaf-text.is-idle),
:deep(.sider .n-menu-item-content--selected .nav-leaf-text.is-idle),
:deep(.sider .n-menu-item-content--child-active .nav-leaf-text.is-idle) {
  color: inherit;
}
:deep(.nav-count-badge) {
  flex: none;
  min-width: 20px;
  height: 17px;
  line-height: 17px;
  padding: 0 5px;
  border-radius: 9px;
  font-size: 10.5px;
  font-weight: 600;
  text-align: center;
  color: #cbd5e1;
  background: rgba(148, 163, 184, 0.2);
  font-variant-numeric: tabular-nums;
}
:deep(.nav-count-badge.is-zero) {
  color: rgba(148, 163, 184, 0.72);
  background: rgba(148, 163, 184, 0.1);
  font-weight: 500;
}
:deep(.sider.collapsed .nav-count-badge) {
  display: none;
}
:deep(.sider .n-menu .n-menu-item-divider) {
  margin: 4px 12px !important;
  background-color: rgba(148, 163, 184, 0.16) !important;
}

.main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
}
.topbar {
  height: 50px;
  flex: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 0 12px;
  background: var(--ws-bg-card);
  border-bottom: 1px solid var(--ws-border);
}
.topbar-left {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.topbar-crumb {
  display: flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
  margin: 0 2px;
}
.crumb-sep {
  color: var(--ws-text-2);
  opacity: 0.6;
  flex: none;
}
.crumb-label {
  font-size: 13.5px;
  color: var(--ws-text-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.crumb-label.active {
  color: var(--ws-text);
  font-weight: 600;
}
.topbar-right {
  display: flex;
  align-items: center;
  gap: 5px;
  flex: none;
}
.search-trigger {
  display: flex;
  align-items: center;
  gap: 7px;
  height: 30px;
  padding: 0 10px;
  margin-right: 4px;
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  background: var(--ws-bg-soft);
  color: var(--ws-text-2);
  cursor: pointer;
  font-size: 12.5px;
  transition: border-color 0.15s, color 0.15s;
}
.search-trigger:hover {
  border-color: var(--ws-primary);
  color: var(--ws-text);
}
.search-trigger kbd {
  font-size: 10.5px;
  font-family: inherit;
  border: 1px solid var(--ws-border);
  border-radius: 4px;
  padding: 0 4px;
  line-height: 17px;
  background: var(--ws-bg-card);
}
.update-trigger {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 30px;
  padding: 0 10px;
  margin-right: 2px;
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  background: var(--ws-bg-soft);
  color: var(--ws-text-2);
  cursor: pointer;
  font-size: 12.5px;
  white-space: nowrap;
  transition: border-color 0.15s, color 0.15s, background 0.15s;
}
.update-trigger:hover {
  border-color: var(--ws-primary);
  color: var(--ws-text);
}
.update-trigger.has-update {
  border-color: var(--ws-primary);
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  font-weight: 600;
}
.update-trigger.has-update:hover {
  color: var(--ws-primary);
}
.update-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--ws-primary);
  flex: none;
}
.task-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border-radius: 999px;
  border: 1px solid var(--ws-primary);
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}
.task-spin {
  animation: ws-spin 1.1s linear infinite;
}
@keyframes ws-spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}
.theme-pop {
  padding: 2px 0;
}
.theme-pop-title {
  font-size: 12px;
  font-weight: 600;
  color: var(--ws-text-2);
  margin-bottom: 8px;
}
.theme-mode-row {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 6px;
}
.theme-mode-btn {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 3px;
  padding: 7px 4px;
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  background: var(--ws-bg-soft);
  color: var(--ws-text-2);
  font-size: 11px;
  cursor: pointer;
  transition: all 0.15s;
}
.theme-mode-btn:hover {
  border-color: var(--ws-primary);
  color: var(--ws-text);
}
.theme-mode-btn.active {
  border-color: var(--ws-primary);
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  font-weight: 600;
}
.accent-row {
  display: flex;
  gap: 10px;
  align-items: center;
}
.accent-dot {
  width: 28px;
  height: 28px;
  border-radius: 50%;
  border: 2px solid transparent;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  color: #fff;
  font-size: 13px;
  font-weight: 700;
  transition: transform 0.15s, box-shadow 0.15s;
}
.accent-dot:hover {
  transform: scale(1.08);
}
.accent-dot.active {
  box-shadow: 0 0 0 2px var(--ws-bg-card), 0 0 0 4px var(--ws-primary);
}
.accent-caption {
  font-size: 11.5px;
  margin-top: 8px;
}
.user-trigger {
  display: flex;
  align-items: center;
  gap: 6px;
  border: none;
  background: transparent;
  cursor: pointer;
  padding: 3px 6px;
  border-radius: 6px;
  color: var(--ws-text);
  font-size: 13px;
}
.user-trigger:hover {
  background: var(--ws-bg-soft);
}

/* 多标签快捷栏 */
.tab-bar {
  height: 34px;
  flex: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 0 12px;
  background: var(--ws-bg-card);
  border-bottom: 1px solid var(--ws-border);
}
.tab-scroll {
  display: flex;
  align-items: center;
  gap: 4px;
  overflow-x: auto;
  overflow-y: hidden;
  min-width: 0;
  flex: 1;
  scrollbar-width: none;
}
.tab-scroll::-webkit-scrollbar {
  display: none;
}
.page-tab {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 24px;
  padding: 0 8px 0 9px;
  border-radius: 5px;
  font-size: 12px;
  color: var(--ws-text-2);
  background: var(--ws-bg-soft);
  border: 1px solid transparent;
  cursor: pointer;
  white-space: nowrap;
  flex: none;
  transition: all 0.12s;
  user-select: none;
}
.page-tab:hover {
  color: var(--ws-text);
  border-color: var(--ws-border);
}
.page-tab.active {
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  border-color: rgba(32, 165, 58, 0.25);
  border-color: color-mix(in srgb, var(--ws-primary) 30%, transparent);
  font-weight: 600;
}
.page-tab-dot {
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: currentColor;
  opacity: 0.35;
}
.page-tab.active .page-tab-dot {
  opacity: 1;
}
.page-tab-close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 15px;
  height: 15px;
  border: none;
  background: transparent;
  color: inherit;
  border-radius: 3px;
  cursor: pointer;
  padding: 0;
  opacity: 0.65;
}
.page-tab-close:hover {
  opacity: 1;
  background: rgba(148, 163, 184, 0.28);
}
.tab-clear {
  border: none;
  background: transparent;
  color: var(--ws-text-2);
  font-size: 11.5px;
  cursor: pointer;
  padding: 2px 6px;
  border-radius: 4px;
  white-space: nowrap;
  flex: none;
}
.tab-clear:hover {
  color: var(--ws-primary);
  background: var(--ws-bg-soft);
}

.content {
  flex: 1;
  overflow: auto;
  min-height: 0;
}
.pwd-tip {
  font-size: 13px;
  margin-bottom: 12px;
}
.pwd-error {
  color: #ef4444;
  font-size: 13px;
  margin-top: 4px;
}
.pwd-foot {
  display: flex;
  justify-content: space-between;
  align-items: center;
  width: 100%;
}
.pwd-foot-right {
  display: flex;
  gap: 8px;
  margin-left: auto;
}
@media (max-width: 780px) {
  .search-text,
  .search-trigger kbd,
  .update-text,
  .user-name,
  .theme-quick-btn {
    display: none;
  }
  .search-trigger,
  .update-trigger {
    padding: 0 8px;
  }
  .update-dot {
    position: absolute;
    top: 4px;
    right: 4px;
  }
  .topbar {
    padding: 0 8px;
  }
}
</style>

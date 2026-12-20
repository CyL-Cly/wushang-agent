<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterView, useRoute, useRouter } from 'vue-router'
import {
  NAvatar,
  NBadge,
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
  NTag,
  useDialog,
  useMessage,
  type MenuOption,
} from 'naive-ui'
import {
  Activity,
  Archive,
  Bell,
  Boxes,
  CalendarClock,
  Cog,
  Folder,
  Globe,
  LayoutDashboard,
  ListTodo,
  LogOut,
  Menu as MenuIcon,
  Monitor,
  Moon,
  Package,
  PanelLeftClose,
  PanelLeftOpen,
  KeyRound,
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
} from 'lucide-vue-next'
import { useAuthStore } from '../stores/auth'
import { useThemeStore, type ThemeMode } from '../stores/theme'
import { useTaskStore } from '../stores/tasks'
import { api } from '../api'
import { errorMessage } from '../api/client'
import { menuItems, type MenuItem } from '../router/menu'
import { apiUrl } from '../api/client'
import CommandPalette, { type PaletteAction } from '../components/CommandPalette.vue'
import TaskDrawer from '../components/TaskDrawer.vue'

const auth = useAuthStore()
const theme = useThemeStore()
const tasks = useTaskStore()
const router = useRouter()
const route = useRoute()
const message = useMessage()
const dialog = useDialog()

const COLLAPSE_KEY = 'wushang.sider.collapsed'
const collapsed = ref(localStorage.getItem(COLLAPSE_KEY) === '1')
const isMobile = ref(typeof window !== 'undefined' ? window.innerWidth < 900 : false)
const mobileNav = ref(false)
const paletteOpen = ref(false)
const pwdOpen = ref(false)
const pwdSaving = ref(false)
const pwdForm = ref({ old: '', next: '', confirm: '' })
const pwdError = ref('')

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

function buildOptions(items: MenuItem[]): MenuOption[] {
  return items.map((it) => ({
    key: it.path || it.key,
    label: it.label,
    icon: it.icon && iconMap[it.icon] ? () => h(NIcon, { component: iconMap[it.icon!] as never }) : undefined,
    children: it.children ? buildOptions(it.children) : undefined,
  }))
}

const menuOptions = computed(() => buildOptions(menuItems))
const activeKey = computed(() => route.path)
const currentTitle = computed(() => (route.meta.title as string) || '')

watch(collapsed, (v) => {
  try {
    localStorage.setItem(COLLAPSE_KEY, v ? '1' : '0')
  } catch {
    // ignore
  }
})

watch(
  () => route.fullPath,
  () => {
    mobileNav.value = false
  },
)

function onResize() {
  isMobile.value = window.innerWidth < 900
  if (!isMobile.value) mobileNav.value = false
}

function navigate(key: string) {
  mobileNav.value = false
  if (key !== route.path) void router.push(key)
}

// ---- 主题 ----
const themeOptions = [
  { label: '明亮', key: 'light', icon: () => h(NIcon, { component: Sun }) },
  { label: '深色', key: 'dark', icon: () => h(NIcon, { component: Moon }) },
  { label: '跟随系统', key: 'system', icon: () => h(NIcon, { component: Monitor }) },
]
const themeIcon = computed(() => (theme.mode === 'system' ? Monitor : theme.isDark ? Moon : Sun))

// ---- 用户菜单 ----
function onUserMenu(key: string) {
  if (key === 'password') {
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

const userOptions = [
  { label: '修改密码', key: 'password', icon: () => h(NIcon, { component: KeyRound }) },
  { type: 'divider', key: 'd1' },
  { label: '退出登录', key: 'logout', icon: () => h(NIcon, { component: LogOut }) },
]

const roleLabel = computed(() => (auth.isAdmin ? '管理员' : auth.user?.role === 'readonly' || auth.user?.role === 'viewer' ? '只读用户' : auth.user?.role || ''))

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
  { id: 'refresh', title: '刷新当前页面数据', subtitle: '操作', keywords: 'refresh reload', run: () => window.dispatchEvent(new CustomEvent('ws:refresh')) },
  { id: 'theme-light', title: '主题：明亮', subtitle: '操作', keywords: 'theme light 主题', run: () => theme.setMode('light' as ThemeMode) },
  { id: 'theme-dark', title: '主题：深色', subtitle: '操作', keywords: 'theme dark 主题', run: () => theme.setMode('dark' as ThemeMode) },
  { id: 'theme-system', title: '主题：跟随系统', subtitle: '操作', keywords: 'theme system 主题', run: () => theme.setMode('system' as ThemeMode) },
  { id: 'copy-url', title: '复制面板登录地址', subtitle: '操作', keywords: 'copy url entry 入口', run: copyEntryUrl },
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
  if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
    e.preventDefault()
    paletteOpen.value = !paletteOpen.value
  }
}

onMounted(() => {
  window.addEventListener('keydown', onGlobalKey)
  window.addEventListener('resize', onResize)
  tasks.startPolling(4000)
})

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onGlobalKey)
  window.removeEventListener('resize', onResize)
  tasks.stopPolling()
})
</script>

<template>
  <div class="shell">
    <!-- 桌面端侧栏 -->
    <aside v-if="!isMobile" class="sider" :class="{ collapsed }">
      <div class="sider-brand" @click="router.push('/')">
        <div class="brand-logo">
          <n-icon :component="Server" :size="20" />
        </div>
        <div v-if="!collapsed" class="brand-text">
          <div class="brand-name">{{ auth.panelName }}</div>
          <div class="brand-ver">v{{ auth.version || '-' }}</div>
        </div>
      </div>
      <div class="sider-menu">
        <n-menu
          :value="activeKey"
          :options="menuOptions"
          :collapsed="collapsed"
          :collapsed-width="64"
          :collapsed-icon-size="20"
          :indent="18"
          :root-indent="18"
          @update:value="navigate"
        />
      </div>
      <div class="sider-foot" :class="{ center: collapsed }">
        <span v-if="!collapsed">Wushang Server Panel</span>
      </div>
    </aside>

    <!-- 移动端抽屉菜单 -->
    <n-drawer v-model:show="mobileNav" placement="left" :width="250" display-directive="show">
      <n-drawer-content body-content-style="padding: 0" :native-scrollbar="false">
        <div class="sider-brand drawer-brand">
          <div class="brand-logo">
            <n-icon :component="Server" :size="20" />
          </div>
          <div class="brand-text">
            <div class="brand-name">{{ auth.panelName }}</div>
            <div class="brand-ver">v{{ auth.version || '-' }}</div>
          </div>
        </div>
        <n-menu :value="activeKey" :options="menuOptions" @update:value="navigate" />
      </n-drawer-content>
    </n-drawer>

    <div class="main">
      <header class="topbar">
        <div class="topbar-left">
          <n-button v-if="!isMobile" quaternary circle :title="collapsed ? '展开菜单' : '收起菜单'" @click="collapsed = !collapsed">
            <template #icon>
              <n-icon :component="collapsed ? PanelLeftOpen : PanelLeftClose" />
            </template>
          </n-button>
          <n-button v-else quaternary circle title="打开菜单" @click="mobileNav = true">
            <template #icon>
              <n-icon :component="MenuIcon" />
            </template>
          </n-button>
          <span class="topbar-title">{{ currentTitle }}</span>
        </div>

        <div class="topbar-right">
          <button class="search-trigger" title="全局搜索 (Ctrl+K)" @click="paletteOpen = true">
            <n-icon :component="Search" :size="16" />
            <span class="search-text">搜索页面或操作…</span>
            <kbd>Ctrl K</kbd>
          </button>

          <n-badge :value="tasks.activeCount" :max="99" :show="tasks.activeCount > 0" type="info">
            <n-button quaternary circle title="任务中心" @click="tasks.openTaskCenter()">
              <template #icon>
                <n-icon :component="Bell" />
              </template>
            </n-button>
          </n-badge>

          <n-dropdown trigger="click" :options="themeOptions" :value="theme.mode" @select="(k: ThemeMode) => theme.setMode(k)">
            <n-button quaternary circle :title="'主题：' + (theme.mode === 'system' ? '跟随系统' : theme.mode === 'dark' ? '深色' : '明亮')">
              <template #icon>
                <n-icon :component="themeIcon" />
              </template>
            </n-button>
          </n-dropdown>

          <n-dropdown trigger="click" :options="userOptions" @select="onUserMenu">
            <button class="user-trigger">
              <n-avatar round :size="28" color="#2563eb">{{ (auth.user?.name || '?').slice(0, 1).toUpperCase() }}</n-avatar>
              <span class="user-name">{{ auth.user?.name }}</span>
              <n-tag v-if="roleLabel" size="tiny" :bordered="false" :type="auth.isAdmin ? 'info' : 'default'">{{ roleLabel }}</n-tag>
            </button>
          </n-dropdown>
        </div>
      </header>

      <main class="content">
        <router-view />
      </main>
    </div>

    <CommandPalette v-model:show="paletteOpen" :actions="paletteActions" />
    <TaskDrawer
      :show="tasks.drawerOpen"
      @update:show="(v: boolean) => (v ? tasks.openTaskCenter() : tasks.closeTaskCenter())"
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
  width: 220px;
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
}
.sider.collapsed {
  width: 64px;
}
.sider-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 14px 14px;
  cursor: pointer;
  border-bottom: 1px solid rgba(148, 163, 184, 0.15);
  min-height: 58px;
  flex: none;
}
.sider.collapsed .sider-brand {
  justify-content: center;
  padding: 14px 0;
}
.sider-brand .brand-logo {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  background: linear-gradient(135deg, #2563eb, #0ea5e9);
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
}
.brand-text {
  min-width: 0;
}
.brand-name {
  font-weight: 600;
  font-size: 15px;
  color: #f8fafc;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 150px;
}
.brand-ver {
  font-size: 11px;
  color: #94a3b8;
}
.sider-menu {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
  overscroll-behavior: contain;
  padding: 6px 0;
}
.sider-foot {
  padding: 10px 14px;
  font-size: 11px;
  color: #64748b;
  border-top: 1px solid rgba(148, 163, 184, 0.15);
  white-space: nowrap;
  flex: none;
}
.sider-foot.center {
  text-align: center;
}
.drawer-brand {
  background: var(--ws-sidebar-bg);
  color: var(--ws-sidebar-text);
}
:deep(.sider .n-menu-item-content-header) {
  color: var(--ws-sidebar-text);
}
:deep(.sider .n-menu-item-content--selected .n-menu-item-content-header) {
  color: #fff;
}
:deep(.sider .n-menu-item-content--selected) {
  background: var(--ws-sidebar-active) !important;
}
:deep(.sider .n-menu-item-content--selected::before) {
  background: transparent !important;
}
:deep(.sider .n-menu-item-content) {
  color: var(--ws-sidebar-text);
}

.main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
}
.topbar {
  height: 58px;
  flex: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 0 14px;
  background: var(--ws-bg-card);
  border-bottom: 1px solid var(--ws-border);
}
.topbar-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.topbar-title {
  font-size: 16px;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.topbar-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: none;
}
.search-trigger {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 34px;
  padding: 0 10px;
  margin-right: 4px;
  border: 1px solid var(--ws-border);
  border-radius: 8px;
  background: var(--ws-bg-soft);
  color: var(--ws-text-2);
  cursor: pointer;
  font-size: 13px;
  transition: border-color 0.15s;
}
.search-trigger:hover {
  border-color: #2563eb;
}
.search-trigger kbd {
  font-size: 11px;
  font-family: inherit;
  border: 1px solid var(--ws-border);
  border-radius: 4px;
  padding: 0 5px;
  line-height: 18px;
  background: var(--ws-bg-card);
}
.user-trigger {
  display: flex;
  align-items: center;
  gap: 6px;
  border: none;
  background: transparent;
  cursor: pointer;
  padding: 4px 6px;
  border-radius: 8px;
  color: var(--ws-text);
  font-size: 13px;
}
.user-trigger:hover {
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
@media (max-width: 700px) {
  .search-text,
  .search-trigger kbd,
  .user-name {
    display: none;
  }
  .search-trigger {
    padding: 0 9px;
  }
  .topbar {
    padding: 0 8px;
  }
}
</style>
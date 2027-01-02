<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NCheckboxGroup,
  NDataTable,
  NEmpty,
  NForm,
  NFormItem,
  NIcon,
  NInput,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Download, Play, Square, RotateCw, Trash2, Settings2, Plus, Copy, Code2, ExternalLink, Search, ArrowUpRight } from 'lucide-vue-next'
import {
  nodeApi,
  settingsApi,
  softwareApi,
  softwareStoreApi,
  webserverApi,
  type AppStoreItem,
  type AppStoreSource,
  type NodeRemoteVersion,
  type WebServerModuleCatalog,
} from '../../api/modules'
import { errorMessage } from '../../api/client'
import { useTaskStore } from '../../stores/tasks'

const message = useMessage()
const tasks = useTaskStore()
const router = useRouter()
const route = useRoute()
type Row = Record<string, any>

const PINNED_KEY = 'wushang.home.pinned'
const swTab = ref<'all' | 'runtime' | 'store' | 'installed' | 'tools'>('all')
const pinnedIds = ref<string[]>(loadPinned())

function loadPinned(): string[] {
  try {
    const raw = localStorage.getItem(PINNED_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string') : []
  } catch {
    return []
  }
}

function isPinned(id: string): boolean {
  if (pinnedIds.value.length === 0) return !!data.value?.[id]?.installed
  return pinnedIds.value.includes(id)
}

function togglePin(id: string, checked: boolean) {
  let next = pinnedIds.value.length
    ? [...pinnedIds.value]
    : SERVICES.filter((s) => data.value?.[s.id]?.installed).map((s) => s.id)
  if (checked) {
    if (!next.includes(id)) next.push(id)
  } else {
    next = next.filter((x) => x !== id)
  }
  pinnedIds.value = next
  try {
    localStorage.setItem(PINNED_KEY, JSON.stringify(next))
  } catch {
    // ignore
  }
  message.success(checked ? '已固定到首页' : '已从首页取消固定')
}

const data = ref<Row | null>(null)
const webserver = ref('auto')
const loading = ref(false)
const installer = reactive({
  show: false,
  id: '',
  title: '',
  version: '22.12.0',
  busy: false,
  wsLoading: false,
  wsCatalog: null as WebServerModuleCatalog | null,
  wsVersions: [] as string[],
  nodeLoading: false,
  nodeRemoteVersions: [] as NodeRemoteVersion[],
  modules: [] as string[],
  addons: [] as string[],
  customModulesText: '',
})
const isWebInstaller = computed(() => installer.id === 'openresty' || installer.id === 'nginx')
const isOpenRestyInstaller = computed(() => installer.id === 'openresty')
const installerAddons = computed(() =>
  (installer.wsCatalog?.addons || []).filter((a) => a.servers.includes(installer.id)),
)
const installerVersionOptions = computed(() => installer.wsVersions.map((v) => ({ label: v, value: v })))
const nodeVersionOptions = computed(() =>
  installer.nodeRemoteVersions.map((v) => ({
    label: v.lts ? `v${v.version} (LTS ${v.lts})` : `v${v.version}`,
    value: v.version,
  })),
)

interface NodeVersionEntry {
  version: string
  current: boolean
}

function getNodeVersions(info: Row | undefined | null): NodeVersionEntry[] {
  const raw = info?.versions
  if (!Array.isArray(raw)) return []
  const out: NodeVersionEntry[] = []
  for (const item of raw) {
    if (typeof item === 'string') {
      const v = item.replace(/^v/i, '').trim()
      if (v) out.push({ version: v, current: info?.current === v })
    } else if (item && typeof item === 'object' && typeof item.version === 'string') {
      const v = item.version.replace(/^v/i, '').trim()
      if (v) out.push({ version: v, current: !!item.current || (!!info?.current && info.current === v) })
    }
  }
  return out
}

const effectiveWebServerLabel = computed(() => {
  const eff = data.value?.webserver
  if (eff === 'openresty') return 'OpenResty'
  if (eff === 'nginx') return 'Nginx'
  return ''
})

async function loadNodeInstaller() {
  installer.nodeLoading = true
  installer.nodeRemoteVersions = []
  try {
    const res = await nodeApi.versions()
    if (installer.id !== 'nodejs') return
    installer.nodeRemoteVersions = res.remote || []
    const lts = installer.nodeRemoteVersions.find((v) => !!v.lts)
    installer.version = lts?.version || installer.nodeRemoteVersions[0]?.version || '22.12.0'
  } catch (e) {
    if (installer.id !== 'nodejs') return
    installer.version = '22.12.0'
    message.warning('读取 Node.js 版本列表失败，可手动输入版本号：' + errorMessage(e))
  } finally {
    if (installer.id === 'nodejs') installer.nodeLoading = false
  }
}

async function setDefaultNode(version: string) {
  try {
    await nodeApi.setDefault(version)
    message.success(`已切换默认 Node.js 版本为 v${version}`)
    await load()
  } catch (e) {
    message.error('切换版本失败：' + errorMessage(e))
  }
}

const storeLoading = ref(false)
const storeSyncing = ref(false)
const hostArch = ref('')
const defaultSourceUrl = ref('https://wushang.dagongren.tech/app-store/apps.json')
const storeSources = ref<AppStoreSource[]>([])
const storeApps = ref<AppStoreItem[]>([])
const storeSearch = ref('')
const storeCategory = ref<string | null>(null)

const storeInstallModal = reactive({
  show: false,
  app: null as AppStoreItem | null,
  uninstall: false,
  busy: false,
  remaining: 0,
  riskToken: undefined as string | undefined,
})

const scriptModal = reactive({
  show: false,
  title: '',
  script: '',
})

const sourcesModal = reactive({
  show: false,
  editingId: null as number | null,
  name: '',
  url: '',
  enabled: true,
  saving: false,
})

const SERVICES = [
  { id: 'openresty', name: 'OpenResty', desc: '高性能 Web 服务器与 Lua 扩展', color: '#16a34a', route: '/sites/webserver?server=openresty' },
  { id: 'nginx', name: 'Nginx', desc: '轻量稳定的反向代理与静态服务器', color: '#15803d', route: '/sites/webserver?server=nginx' },
  { id: 'redis', name: 'Redis', desc: '内存数据结构与高速缓存服务', color: '#dc2626', route: '' },
  { id: 'docker', name: 'Docker', desc: '容器运行时与 Compose 编排', color: '#2563eb', route: '/docker' },
  { id: 'nodejs', name: 'Node.js', desc: 'JavaScript 服务端运行环境', color: '#65a30d', route: '' },
]

// 从其他页面进入时只定位软件，仍由用户确认安装。
watch(() => route.query, ({ app, tab }) => {
  const runtime = SERVICES.find((s) => s.id === app)
  const tool = app === 'ufw' || app === 'fail2ban' ? app : ''
  swTab.value = runtime ? 'runtime' : tool || tab === 'tools' ? 'tools' : 'all'
  storeSearch.value = runtime?.id || tool
}, { immediate: true })

watch(() => tasks.newSuccesses, (completed) => {
  const changes = completed.filter((t) => ['install', 'uninstall', 'compile'].includes(t.kind || ''))
  if (changes.some((t) => !String(t.lock_key).startsWith('store:'))) void load()
  if (changes.some((t) => !String(t.lock_key).startsWith('software:'))) void loadStore()
})

const filteredServices = computed(() => {
  const q = storeSearch.value.trim().toLowerCase()
  return SERVICES.filter((s) => {
    if (swTab.value === 'installed' && !data.value?.[s.id]?.installed) return false
    if (!q) return true
    return s.name.toLowerCase().includes(q) || s.id.toLowerCase().includes(q) || s.desc.toLowerCase().includes(q)
  })
})

const filteredTools = computed(() => {
  const list: Row[] = data.value?.tools || []
  const q = storeSearch.value.trim().toLowerCase()
  return list.filter((t) => {
    if (swTab.value === 'installed' && !t.installed) return false
    if (!q) return true
    return `${t.name || ''} ${t.id || ''} ${t.description || ''}`.toLowerCase().includes(q)
  })
})

const showStoreSection = computed(() => swTab.value === 'all' || swTab.value === 'store' || swTab.value === 'installed')
const showRuntimeSection = computed(() => swTab.value === 'all' || swTab.value === 'runtime' || swTab.value === 'installed')
const showToolsSection = computed(() => swTab.value === 'all' || swTab.value === 'tools' || swTab.value === 'installed')

async function load() {
  loading.value = true
  try {
    const [sw, st] = await Promise.all([softwareApi.list(), settingsApi.get()])
    data.value = sw
    webserver.value = st.webserver || 'auto'
  } catch (e) {
    message.error('读取软件信息失败：' + errorMessage(e))
  } finally {
    loading.value = false
  }
}

async function loadStore(refresh = false) {
  storeLoading.value = true
  try {
    const res = await softwareStoreApi.list(refresh)
    hostArch.value = res.host_arch || ''
    if (res.default_source_url) defaultSourceUrl.value = res.default_source_url
    storeSources.value = res.sources || []
    storeApps.value = res.apps || []
  } catch (e) {
    message.error('读取应用商店失败：' + errorMessage(e))
  } finally {
    storeLoading.value = false
  }
}

async function refreshAll() {
  await Promise.all([load(), loadStore(false)])
}

async function syncStore() {
  storeSyncing.value = true
  try {
    const results = await softwareStoreApi.sync()
    const failed = results.filter((r) => !r.ok)
    if (failed.length) {
      message.warning(`部分商店源同步失败：${failed.map((f) => `${f.name}(${f.error})`).join('；')}`)
    } else {
      message.success('应用商店源已同步')
    }
    await loadStore(false)
  } catch (e) {
    message.error('同步失败：' + errorMessage(e))
  } finally {
    storeSyncing.value = false
  }
}

const categoryOptions = computed(() => {
  const set = new Set<string>()
  for (const app of storeApps.value) {
    if (app.category) set.add(app.category)
  }
  return Array.from(set).map((c) => ({ label: c, value: c }))
})

const filteredStoreApps = computed(() => {
  const q = storeSearch.value.trim().toLowerCase()
  return storeApps.value.filter((app) => {
    if (swTab.value === 'installed' && !app.installed) return false
    if (storeCategory.value && app.category !== storeCategory.value) return false
    if (!q) return true
    return (
      app.name.toLowerCase().includes(q) ||
      app.id.toLowerCase().includes(q) ||
      (app.description || '').toLowerCase().includes(q) ||
      (app.category || '').toLowerCase().includes(q)
    )
  })
})

const failedSources = computed(() => storeSources.value.filter((s) => s.enabled && s.last_error))
const unverifiedSources = computed(() => storeSources.value.filter((s) => s.enabled && !s.last_error && s.trusted === false))
const storeActionLabel = computed(() => storeInstallModal.uninstall ? '卸载' : storeInstallModal.app?.update_available ? '更新' : '安装')
const storeRiskPending = computed(() => !storeInstallModal.app?.trusted && (!storeInstallModal.riskToken || storeInstallModal.remaining > 0))

watch(() => storeInstallModal.show, async (show, _, onCleanup) => {
  storeInstallModal.riskToken = undefined
  storeInstallModal.remaining = 0
  const app = storeInstallModal.app
  if (!show || !app || app.trusted) return

  let cancelled = false
  let timer: number | undefined
  onCleanup(() => {
    cancelled = true
    window.clearInterval(timer)
  })
  storeInstallModal.remaining = 5
  try {
    const { token } = await softwareStoreApi.review(app, storeInstallModal.uninstall)
    if (cancelled) return
    if (!token) throw new Error('获取风险确认凭据失败，请重试')
    storeInstallModal.riskToken = token
    const deadline = performance.now() + 5000
    timer = window.setInterval(() => {
      storeInstallModal.remaining = Math.max(0, Math.ceil((deadline - performance.now()) / 1000))
      if (!storeInstallModal.remaining) window.clearInterval(timer)
    }, 100)
  } catch (e) {
    if (cancelled) return
    storeInstallModal.show = false
    message.error(errorMessage(e))
  }
}, { flush: 'sync' })

function openStoreInstall(app: AppStoreItem, uninstall = false) {
  storeInstallModal.uninstall = uninstall
  storeInstallModal.app = app
  storeInstallModal.show = true
}

async function confirmStoreInstall() {
  if (!storeInstallModal.app || storeInstallModal.busy || storeRiskPending.value) return
  storeInstallModal.busy = true
  try {
    const r = storeInstallModal.uninstall
      ? await softwareStoreApi.uninstall(storeInstallModal.app, storeInstallModal.riskToken)
      : await softwareStoreApi.install(storeInstallModal.app, storeInstallModal.riskToken)
    storeInstallModal.show = false
    message.success(`已创建 ${storeInstallModal.app.name} ${storeActionLabel.value}任务`)
    tasks.openTaskCenter(r)
  } catch (e) {
    storeInstallModal.show = false
    void loadStore()
    message.error(errorMessage(e))
  } finally {
    storeInstallModal.busy = false
  }
}

async function storeAct(app: AppStoreItem, action: string) {
  try {
    const r = await softwareStoreApi.action(app.id, action)
    if (r.ok) message.success('操作完成')
    else message.warning(r.output || '操作未成功')
    await loadStore(false)
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

function openScriptModal(app: AppStoreItem) {
  scriptModal.title = `${app.name} v${app.version} 安装脚本`
  scriptModal.script = app.install_command
  scriptModal.show = true
}

async function copyText(text: string, label: string) {
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    message.success(`已复制${label}`)
  } catch {
    message.warning('复制失败，请手动选择复制')
  }
}

function openSourcesModal() {
  resetSourceForm()
  sourcesModal.show = true
}

function resetSourceForm() {
  sourcesModal.editingId = null
  sourcesModal.name = ''
  sourcesModal.url = ''
  sourcesModal.enabled = true
}

function editSource(src: AppStoreSource) {
  sourcesModal.editingId = src.id
  sourcesModal.name = src.name
  sourcesModal.url = src.url
  sourcesModal.enabled = src.enabled
}

async function saveSource() {
  if (!sourcesModal.name.trim() || !sourcesModal.url.trim()) {
    message.warning('请填写商店源名称和 JSON 地址')
    return
  }
  sourcesModal.saving = true
  try {
    if (sourcesModal.editingId !== null) {
      await softwareStoreApi.updateSource(sourcesModal.editingId, {
        name: sourcesModal.name.trim(),
        url: sourcesModal.url.trim(),
        enabled: sourcesModal.enabled,
      })
      message.success('已更新商店源')
    } else {
      await softwareStoreApi.addSource({
        name: sourcesModal.name.trim(),
        url: sourcesModal.url.trim(),
        enabled: sourcesModal.enabled,
      })
      message.success('已添加商店源')
    }
    resetSourceForm()
    await loadStore(false)
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    sourcesModal.saving = false
  }
}

async function toggleSource(src: AppStoreSource, enabled: boolean) {
  try {
    await softwareStoreApi.updateSource(src.id, { enabled })
    await loadStore(false)
  } catch (e) {
    message.error('更新失败：' + errorMessage(e))
  }
}

async function removeSource(src: AppStoreSource) {
  try {
    await softwareStoreApi.deleteSource(src.id)
    message.success('已删除商店源')
    await loadStore(false)
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

async function loadWebInstaller(id: string) {
  installer.wsLoading = true
  installer.wsCatalog = null
  installer.wsVersions = []
  installer.modules = []
  installer.addons = []
  const [catRes, verRes] = await Promise.allSettled([webserverApi.modules(), webserverApi.versions(id)])
  if (installer.id !== id) return
  if (catRes.status === 'fulfilled') {
    installer.wsCatalog = catRes.value
    installer.modules = [...(catRes.value.module_defaults?.[id] ?? catRes.value.defaults)]
    installer.addons = [...(catRes.value.addon_defaults?.[id] || [])]
  } else {
    message.error('读取模块目录失败：' + errorMessage(catRes.reason))
  }
  if (verRes.status === 'fulfilled') {
    installer.wsVersions = verRes.value.upstream || []
    installer.version = verRes.value.latest || installer.wsVersions[0] || ''
  } else {
    installer.version = ''
    message.warning('读取上游版本失败，将按最新版本安装：' + errorMessage(verRes.reason))
  }
  installer.wsLoading = false
}

function openInstall(id: string) {
  installer.id = id
  installer.title = SERVICES.find((s) => s.id === id)?.name || id
  installer.version = id === 'nodejs' ? '22.12.0' : ''
  installer.modules = []
  installer.addons = []
  installer.customModulesText = ''
  installer.wsCatalog = null
  installer.wsVersions = []
  installer.nodeRemoteVersions = []
  installer.nodeLoading = false
  installer.show = true
  if (id === 'openresty' || id === 'nginx') void loadWebInstaller(id)
  if (id === 'nodejs') void loadNodeInstaller()
}

async function confirmInstall() {
  installer.busy = true
  try {
    const body: Row = { id: installer.id }
    if (installer.id === 'nodejs') body.version = installer.version
    if (isWebInstaller.value) {
      body.version = installer.version
      body.modules = installer.modules
      body.addons = installer.addons
      body.custom_modules = installer.customModulesText
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean)
    }
    const r = await softwareApi.install(body)
    installer.show = false
    message.success('安装任务已创建')
    tasks.openTaskCenter(r)
  } catch (e) {
    message.error('安装失败：' + errorMessage(e))
  } finally {
    installer.busy = false
  }
}

async function act(id: string, action: string) {
  try {
    const r = await softwareApi.action(id, action)
    if (r.ok) message.success('操作完成')
    else message.warning(r.output || '操作未成功')
    await load()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

async function uninstall(id: string, version?: string) {
  try {
    await softwareApi.uninstall(version ? { id, version } : { id })
    message.success('已卸载')
    await load()
  } catch (e) {
    message.error('卸载失败：' + errorMessage(e))
  }
}

async function installTool(pkg: string) {
  try {
    const r = await softwareApi.install({ id: 'tool', package: pkg })
    message.success(`安装 ${pkg} 的任务已创建`)
    tasks.openTaskCenter(r)
  } catch (e) {
    message.error('安装失败：' + errorMessage(e))
  }
}

async function switchWebServer(id: string) {
  try {
    await softwareApi.setWebServer(id)
    message.success('已切换当前 Web 服务器')
    await load()
  } catch (e) {
    message.error('切换失败：' + errorMessage(e))
  }
}

const toolColumns = computed<DataTableColumns<Row>>(() => [
  { title: '工具', key: 'name', minWidth: 150 },
  { title: '说明', key: 'description', minWidth: 260 },
  {
    title: '状态',
    key: 'installed',
    width: 120,
    render: (r) => h(NTag, { size: 'small', bordered: false, type: r.installed ? 'success' : 'default' }, { default: () => (r.installed ? '已安装' : '未安装') }),
  },
  { title: '版本', key: 'version', minWidth: 160, render: (r) => r.version || '-' },
  {
    title: '操作',
    key: 'actions',
    width: 110,
    render: (row) =>
      row.installed
        ? row.id === 'ufw' || row.id === 'fail2ban'
          ? h(RouterLink, { class: 'ws-link', to: '/security?tab=' + (row.id === 'ufw' ? 'firewall' : 'fail2ban') }, () => '管理')
          : h('span', { class: 'ws-muted' }, '-')
        : h(NButton, { size: 'tiny', secondary: true, onClick: () => installTool(row.id) }, { icon: () => h(Download, { size: 13 }), default: () => '安装' }),
  },
])

const sourceColumns = computed<DataTableColumns<AppStoreSource>>(() => [
  {
    title: '名称',
    key: 'name',
    minWidth: 150,
    render: (r) =>
      h(NSpace, { align: 'center', size: 6 }, () => [
        h('span', r.name),
        r.builtin ? h(NTag, { size: 'tiny', bordered: false, type: 'info' }, () => '默认') : null,
        r.enabled && !r.last_error && r.trusted === false ? h(NTag, { size: 'tiny', type: 'warning' }, () => '未验证') : null,
      ]),
  },
  {
    title: 'JSON 地址',
    key: 'url',
    minWidth: 260,
    render: (r) => h('span', { class: 'ws-mono', style: 'font-size:12px;word-break:break-all' }, r.url),
  },
  {
    title: '启用',
    key: 'enabled',
    width: 80,
    render: (r) => h(NSwitch, { size: 'small', value: r.enabled, onUpdateValue: (v: boolean) => toggleSource(r, v) }),
  },
  {
    title: '操作',
    key: 'actions',
    width: 130,
    render: (r) =>
      h(NSpace, { size: 4 }, () => [
        h(NButton, { size: 'tiny', quaternary: true, onClick: () => editSource(r) }, () => '编辑'),
        r.builtin
          ? null
          : h(
              NPopconfirm,
              { onPositiveClick: () => removeSource(r) },
              {
                trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, () => '删除'),
                default: () => `删除商店源「${r.name}」？`,
              },
            ),
      ]),
  },
])

onMounted(refreshAll)
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">软件商店</h1>
        <div class="ws-muted head-sub">
          安装后会自动打开任务中心。可在<router-link class="ws-link" to="/tasks">后台任务</router-link>查看进度和日志，或到<router-link class="ws-link" to="/services">系统服务</router-link>管理自启。
        </div>
      </div>
      <n-space :size="8">
        <n-button secondary @click="openSourcesModal">
          <template #icon><Settings2 :size="15" /></template>
          商店源 ({{ storeSources.length }})
        </n-button>
        <n-button secondary :loading="storeSyncing" @click="syncStore">
          <template #icon><RefreshCw :size="15" /></template>
          同步商店
        </n-button>
        <n-button secondary :loading="loading || storeLoading" @click="refreshAll">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
      </n-space>
    </div>

    <div class="ws-card sw-filter-card">
      <n-space align="center" :size="8">
        <strong>FRPS</strong>
        <span class="ws-muted">内网穿透服务端，支持一键安装、更新和卸载</span>
      </n-space>
      <n-button size="small" secondary type="primary" @click="router.push('/frps')">
        <template #icon><ArrowUpRight :size="14" /></template>
        管理 FRPS
      </n-button>
    </div>

    <!-- 宝塔风分类筛选条 -->
    <div class="ws-card sw-filter-card">
      <div class="sw-pills">
        <button class="pill-btn" :class="{ active: swTab === 'all' }" @click="swTab = 'all'">全部</button>
        <button class="pill-btn" :class="{ active: swTab === 'runtime' }" @click="swTab = 'runtime'">运行环境 ({{ SERVICES.length }})</button>
        <button class="pill-btn" :class="{ active: swTab === 'store' }" @click="swTab = 'store'">应用商店 ({{ storeApps.length }})</button>
        <button class="pill-btn" :class="{ active: swTab === 'installed' }" @click="swTab = 'installed'">已安装</button>
        <button class="pill-btn" :class="{ active: swTab === 'tools' }" @click="swTab = 'tools'">系统工具 ({{ (data?.tools || []).length }})</button>
      </div>
      <n-space :size="8" align="center">
        <n-input v-model:value="storeSearch" size="small" clearable placeholder="搜索软件名称 / 标识" style="width: 220px">
          <template #prefix><n-icon :component="Search" :size="14" /></template>
        </n-input>
        <n-select
          v-model:value="storeCategory"
          size="small"
          clearable
          placeholder="全部分类"
          :options="categoryOptions"
          style="width: 130px"
        />
      </n-space>
    </div>

    <n-card v-show="showStoreSection" :bordered="true" size="small" style="margin-bottom: 12px">
      <template #header>
        <div class="store-head">
          <n-space align="center" :size="8">
            <span>应用商店</span>
            <n-tag v-if="hostArch" size="tiny" :bordered="false" type="info">当前架构: {{ hostArch }}</n-tag>
          </n-space>
        </div>
      </template>

      <n-alert v-if="failedSources.length" type="warning" :show-icon="true" style="margin-bottom: 12px">
        部分商店源同步异常。缓存仅供查看，执行前会重新同步并校验脚本。
        {{ failedSources.map((s) => `${s.name}: ${s.last_error}`).join('；') }}
      </n-alert>
      <n-alert v-if="unverifiedSources.length" type="warning" style="margin-bottom: 12px">
        {{ unverifiedSources.map((s) => s.name).join('、') }} 未配置可信公钥，无法验证应用来源。执行脚本前请仔细核对，等待 5 秒后再确认。
      </n-alert>

      <div v-if="filteredStoreApps.length" class="svc-grid">
        <n-card
          v-for="app in filteredStoreApps"
          :key="`${app.source_id}:${app.id}`"
          :bordered="true"
          size="small"
          class="store-card"
        >
          <template #header>
            <div class="app-title">
              <span>{{ app.name }}</span>
              <n-tag size="tiny" :bordered="false" type="info" class="ws-mono">v{{ app.version }}</n-tag>
            </div>
          </template>
          <template #header-extra>
            <n-tag v-if="app.update_available" size="tiny" :bordered="false" type="warning">可更新</n-tag>
            <n-tag v-else-if="app.installed" size="tiny" :bordered="false" type="success">已安装</n-tag>
            <n-tag v-else size="tiny" :bordered="false">未安装</n-tag>
          </template>

          <div class="app-desc ws-muted">{{ app.description || '暂无简介' }}</div>

          <n-space :size="4" wrap style="margin-top: 8px">
            <n-tag v-if="!app.trusted" size="tiny" type="warning">来源未验证</n-tag>
            <n-tag v-if="app.category" size="tiny" :bordered="false">{{ app.category }}</n-tag>
            <n-tag v-if="app.arch?.length" size="tiny" :bordered="false" :type="app.arch_supported ? 'default' : 'error'">
              {{ app.arch.join(', ') }}
            </n-tag>
            <n-tag v-if="app.installed && app.service_name" size="tiny" :bordered="false" :type="app.running ? 'success' : 'warning'">
              {{ app.running ? '运行中' : '未运行' }}
            </n-tag>
          </n-space>

          <div v-if="app.installed && app.installed_version" class="svc-line" style="margin-top: 6px">
            <span class="ws-muted">已装版本</span>
            <span class="ws-mono">v{{ app.installed_version }}</span>
          </div>

          <n-space style="margin-top: 10px" :size="6" wrap>
            <n-button
              v-if="!app.installed || app.update_available"
              size="small"
              type="primary"
              :disabled="!app.arch_supported"
              @click="openStoreInstall(app)"
            >
              <template #icon><Download :size="14" /></template>
              {{ app.update_available ? '更新' : '安装' }}
            </n-button>
            <n-button v-if="app.installed && app.service_name" size="small" secondary @click="storeAct(app, 'start')">
              <template #icon><Play :size="13" /></template>
              启动
            </n-button>
            <n-button v-if="app.installed && app.service_name" size="small" quaternary @click="storeAct(app, 'stop')">
              <template #icon><Square :size="13" /></template>
              停止
            </n-button>
            <n-button v-if="app.installed && app.service_name" size="small" quaternary @click="storeAct(app, 'restart')">
              <template #icon><RotateCw :size="13" /></template>
              重启
            </n-button>
            <n-button size="small" quaternary @click="openScriptModal(app)">
              <template #icon><Code2 :size="13" /></template>
              脚本
            </n-button>
            <n-button
              v-if="app.homepage"
              size="small"
              quaternary
              tag="a"
              :href="app.homepage"
              target="_blank"
              rel="noreferrer"
            >
              <template #icon><ExternalLink :size="13" /></template>
            </n-button>
            <n-button v-if="app.installed && app.uninstall_command" size="small" quaternary type="error" @click="openStoreInstall(app, true)">
              <template #icon><Trash2 :size="13" /></template>
              卸载
            </n-button>
          </n-space>
        </n-card>
      </div>
      <n-empty v-else :description="storeLoading ? '正在加载应用商店...' : '暂无匹配的应用，请点击「同步商店」或检查商店源配置'" />
    </n-card>

    <n-alert v-show="showRuntimeSection && filteredServices.some(s => s.id === 'nginx' || s.id === 'openresty')" type="info" :show-icon="true" style="margin-bottom: 12px">
      当前 Web 服务器：{{
        webserver === 'auto'
          ? effectiveWebServerLabel
            ? `自动选择（当前生效：${effectiveWebServerLabel}）`
            : '自动选择'
          : webserver === 'openresty'
            ? 'OpenResty'
            : webserver === 'nginx'
              ? 'Nginx'
              : webserver
      }}
      <n-space style="margin-left: 12px" :size="6">
        <n-button size="tiny" :secondary="webserver === 'auto'" :quaternary="webserver !== 'auto'" @click="switchWebServer('auto')">自动</n-button>
        <n-button
          size="tiny"
          :secondary="webserver === 'openresty'"
          :quaternary="webserver !== 'openresty'"
          :disabled="!data?.openresty?.installed"
          @click="switchWebServer('openresty')"
        >
          OpenResty
        </n-button>
        <n-button
          size="tiny"
          :secondary="webserver === 'nginx'"
          :quaternary="webserver !== 'nginx'"
          :disabled="!data?.nginx?.installed"
          @click="switchWebServer('nginx')"
        >
          Nginx
        </n-button>
      </n-space>
    </n-alert>

    <div v-show="showRuntimeSection" class="svc-grid">
      <n-card v-for="s in filteredServices" :key="s.id" :bordered="true" size="small" class="svc-card">
        <template #header>
          <div class="svc-head">
            <div class="svc-badge" :style="{ background: s.color }">{{ s.name.slice(0, 1) }}</div>
            <div class="svc-title-wrap">
              <div class="svc-name-row">
                <span>{{ s.name }}</span>
                <span
                  v-if="data?.[s.id] && 'running' in data[s.id]"
                  class="ws-status-dot"
                  :class="data[s.id].running ? 'ok' : 'off'"
                />
              </div>
              <div class="ws-muted svc-desc">{{ s.desc }}</div>
            </div>
          </div>
        </template>
        <template #header-extra>
          <n-space v-if="data?.[s.id]" :size="4" align="center">
            <n-tag v-if="data[s.id].system_package" size="tiny" :bordered="false" type="info">系统安装</n-tag>
            <n-tag size="tiny" :bordered="false" :type="data[s.id].installed ? 'success' : 'default'">
              {{ data[s.id].installed ? '已安装' : '未安装' }}
            </n-tag>
          </n-space>
        </template>
        <template v-if="data?.[s.id]">
          <div class="svc-line">
            <span class="ws-muted">版本</span>
            <span class="ws-mono">{{ data[s.id].version || '-' }}</span>
          </div>
          <div v-if="'running' in data[s.id]" class="svc-line">
            <span class="ws-muted">服务状态</span>
            <n-tag size="small" :bordered="false" :type="data[s.id].running ? 'success' : 'warning'">
              {{ data[s.id].running ? '运行中' : '未运行' }}
            </n-tag>
          </div>
          <div v-if="s.id === 'nodejs' && getNodeVersions(data[s.id]).length" class="svc-line svc-line-versions">
            <span class="ws-muted">已装版本</span>
            <div class="node-ver-tags">
              <template v-for="nv in getNodeVersions(data[s.id])" :key="nv.version">
                <n-tag
                  size="small"
                  :bordered="false"
                  :type="nv.current ? 'success' : 'default'"
                  :style="!nv.current && getNodeVersions(data[s.id]).length > 1 ? 'cursor: pointer' : ''"
                  class="ws-mono node-ver-tag"
                  @click="!nv.current && getNodeVersions(data[s.id]).length > 1 && setDefaultNode(nv.version)"
                >
                  <span>v{{ nv.version }}</span>
                  <n-popconfirm v-if="getNodeVersions(data[s.id]).length > 1" @positive-click="uninstall('nodejs', nv.version)">
                    <template #trigger>
                      <button type="button" class="node-ver-del" title="卸载此版本" @click.stop>×</button>
                    </template>
                    卸载 Node.js v{{ nv.version }}？
                  </n-popconfirm>
                </n-tag>
              </template>
            </div>
          </div>
          <div class="svc-line">
            <span class="ws-muted">首页显示</span>
            <n-switch size="small" :value="isPinned(s.id)" @update:value="(v: boolean) => togglePin(s.id, v)" />
          </div>
          <n-space style="margin-top: 10px" :size="6" wrap>
            <template v-if="!data[s.id].installed">
              <n-button size="small" type="primary" @click="openInstall(s.id)">
                <template #icon><Download :size="14" /></template>
                安装
              </n-button>
            </template>
            <template v-else-if="s.id === 'nodejs'">
              <n-button size="small" secondary @click="openInstall('nodejs')">
                <template #icon><Download :size="14" /></template>
                安装版本
              </n-button>
              <n-popconfirm
                v-if="getNodeVersions(data[s.id]).length === 1"
                @positive-click="uninstall('nodejs', getNodeVersions(data[s.id])[0].version)"
              >
                <template #trigger>
                  <n-button size="small" quaternary type="error">
                    <template #icon><Trash2 :size="13" /></template>
                    卸载
                  </n-button>
                </template>
                卸载 Node.js v{{ getNodeVersions(data[s.id])[0].version }}？
              </n-popconfirm>
            </template>
            <template v-else>
              <n-button size="small" secondary @click="act(s.id, 'start')">
                <template #icon><Play :size="13" /></template>
                启动
              </n-button>
              <n-button size="small" quaternary @click="act(s.id, 'stop')">
                <template #icon><Square :size="13" /></template>
                停止
              </n-button>
              <n-button size="small" quaternary @click="act(s.id, 'restart')">
                <template #icon><RotateCw :size="13" /></template>
                重启
              </n-button>
              <n-button v-if="s.route" size="small" quaternary @click="router.push(s.route)">
                <template #icon><ArrowUpRight :size="13" /></template>
                管理
              </n-button>
              <n-popconfirm v-if="!data[s.id].system_package" @positive-click="uninstall(s.id)">
                <template #trigger>
                  <n-button size="small" quaternary type="error">
                    <template #icon><Trash2 :size="13" /></template>
                    卸载
                  </n-button>
                </template>
                卸载 {{ s.name }}？站点配置与数据目录可能受影响。
              </n-popconfirm>
            </template>
          </n-space>
        </template>
      </n-card>
    </div>

    <n-card v-show="showToolsSection" :bordered="true" title="系统工具" style="margin-top: 12px" content-style="padding: 0">
      <n-data-table :columns="toolColumns" :data="filteredTools" :row-key="(r: Row) => r.id" size="small" />
    </n-card>

    <n-modal
      v-model:show="installer.show"
      preset="card"
      :title="`安装 ${installer.title}`"
      :style="{ width: isWebInstaller ? 'min(680px, 94vw)' : 'min(440px, 94vw)' }"
    >
      <n-form label-placement="top">
        <n-form-item v-if="installer.id === 'nodejs'" label="版本号">
          <n-select
            v-if="nodeVersionOptions.length"
            v-model:value="installer.version"
            :options="nodeVersionOptions"
            :loading="installer.nodeLoading"
            filterable
            tag
            placeholder="选择或输入版本号，例如 22.12.0"
          />
          <n-input v-else v-model:value="installer.version" :loading="installer.nodeLoading" placeholder="例如 22.12.0" />
        </n-form-item>
        <template v-if="isWebInstaller">
          <n-alert type="info" :show-icon="true" style="margin-bottom: 10px">
            从上游下载源码并编译安装，耗时较长；安装完成后自动写入服务单元并启动。可按需选择常用扩展模块或添加自定义模块。
          </n-alert>
          <n-form-item label="版本">
            <n-select
              v-if="installer.wsVersions.length"
              v-model:value="installer.version"
              :options="installerVersionOptions"
              filterable
              placeholder="选择上游版本"
            />
            <n-input v-else v-model:value="installer.version" placeholder="留空安装最新版本，或输入版本号，例如 1.27.1.2" />
          </n-form-item>
          <n-form-item :label="`常用扩展模块（${installer.title}）`">
            <div style="width: 100%">
              <div v-if="isOpenRestyInstaller" class="ws-muted" style="font-size: 12px; margin-bottom: 4px">
                OpenResty 内置 Lua、echo、headers-more 和 set-misc。默认新装时，443 端口会拒绝未携带 SNI 或域名未匹配的 TLS 握手。
              </div>
              <n-checkbox-group v-model:value="installer.addons">
                <div class="mod-grid">
                  <div v-for="a in installerAddons" :key="a.id" class="mod-item">
                    <n-checkbox :value="a.id" :label="a.name" />
                    <div class="ws-muted mod-desc">{{ a.desc }}</div>
                  </div>
                </div>
              </n-checkbox-group>
            </div>
          </n-form-item>
          <n-form-item label="编译模块">
            <n-checkbox-group v-model:value="installer.modules">
              <div class="mod-grid">
                <div v-for="m in installer.wsCatalog?.modules || []" :key="m.id" class="mod-item">
                  <n-checkbox :value="m.id" :label="m.name" />
                  <div class="ws-muted mod-desc">{{ m.desc }}</div>
                </div>
              </div>
            </n-checkbox-group>
          </n-form-item>
          <n-form-item label="添加模块（自定义）">
            <div style="width: 100%">
              <n-input
                v-model:value="installer.customModulesText"
                type="textarea"
                :autosize="{ minRows: 2, maxRows: 5 }"
                placeholder="每行一个：服务器上的源码目录绝对路径，例如 /root/nginx-http-concat；或 .tar.gz / .tgz / .zip 下载地址"
              />
              <div class="ws-muted" style="font-size: 12px; margin-top: 4px">
                本地路径直接作为 --add-module 编译；下载地址会在编译前自动下载并解压到 /www/server/src 后编译。
              </div>
            </div>
          </n-form-item>
        </template>
        <n-alert v-if="installer.id === 'redis' || installer.id === 'docker'" type="info" :show-icon="true">
          通过系统软件源安装并设置开机自启。
        </n-alert>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="installer.show = false">取消</n-button>
          <n-button type="primary" :loading="installer.busy" :disabled="installer.wsLoading" @click="confirmInstall">
            开始安装
          </n-button>
        </n-space>
      </template>
    </n-modal>

    <n-modal
      v-model:show="storeInstallModal.show"
      preset="card"
      :title="`${storeActionLabel} ${storeInstallModal.app?.name || ''} v${storeInstallModal.app?.version || ''}`"
      :closable="!storeInstallModal.busy"
      :mask-closable="!storeInstallModal.busy"
      :close-on-esc="!storeInstallModal.busy"
      style="width: min(680px, 94vw)"
    >
      <template v-if="storeInstallModal.app">
        <n-alert :type="storeInstallModal.app.trusted ? 'info' : 'warning'" :show-icon="true" style="margin-bottom: 10px">
          <template v-if="storeInstallModal.app.trusted">脚本将以 root 身份运行，请核对来源和内容。</template>
          <template v-else>
            <strong>来源未验证，执行有风险</strong>
            <div>此商店源没有可信公钥，脚本可能被篡改。脚本将以 root 身份运行，可修改系统或删除数据。请核对以下地址和脚本。</div>
          </template>
          <div style="overflow-wrap: anywhere">{{ storeInstallModal.app.source_url }}</div>
          <div class="ws-mono" style="overflow-wrap: anywhere">SHA-256 {{ storeInstallModal.uninstall ? storeInstallModal.app.uninstall_sha256 : storeInstallModal.app.install_sha256 }}</div>
        </n-alert>
        <pre class="script-pre ws-mono">{{ storeInstallModal.uninstall ? storeInstallModal.app.uninstall_command : storeInstallModal.app.install_command }}</pre>
      </template>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary :disabled="storeInstallModal.busy" @click="storeInstallModal.show = false">取消</n-button>
          <n-button
            :type="storeInstallModal.app?.trusted ? 'primary' : 'warning'"
            :disabled="storeRiskPending"
            :loading="storeInstallModal.busy"
            @click="confirmStoreInstall"
          >
            {{ storeInstallModal.app?.trusted ? '确认并开始' : '我已了解风险，继续' }}{{ storeActionLabel }}{{ storeInstallModal.remaining ? `（${storeInstallModal.remaining} 秒）` : '' }}
          </n-button>
        </n-space>
      </template>
    </n-modal>

    <n-modal v-model:show="scriptModal.show" preset="card" :title="scriptModal.title" style="width: min(680px, 94vw)">
      <div class="ws-muted" style="font-size: 12px; margin-bottom: 4px; display: flex; justify-content: space-between; align-items: center">
        <span>安装脚本内容：</span>
        <n-button size="tiny" quaternary @click="copyText(scriptModal.script, '脚本内容')">
          <template #icon><Copy :size="13" /></template>
          复制脚本
        </n-button>
      </div>
      <pre class="script-pre ws-mono">{{ scriptModal.script }}</pre>
    </n-modal>

    <n-modal v-model:show="sourcesModal.show" preset="card" title="应用商店源管理" style="width: min(760px, 94vw)">
      <n-alert type="info" :show-icon="true" style="margin-bottom: 12px">
        默认内置源：<span class="ws-mono">{{ defaultSourceUrl }}</span>
      </n-alert>
      <n-data-table :columns="sourceColumns" :data="storeSources" :row-key="(r: AppStoreSource) => r.id" size="small" style="margin-bottom: 16px" />
      <n-card size="small" :title="sourcesModal.editingId === null ? '添加自定义商店源' : '编辑商店源'">
        <n-form label-placement="top">
          <n-form-item label="名称">
            <n-input v-model:value="sourcesModal.name" placeholder="例如 私有应用商店" />
          </n-form-item>
          <n-form-item label="JSON 地址">
            <n-input v-model:value="sourcesModal.url" placeholder="https://example.com/app-store/apps.json" />
          </n-form-item>
          <n-form-item label="启用状态">
            <n-switch v-model:value="sourcesModal.enabled" />
          </n-form-item>
        </n-form>
        <n-space justify="end">
          <n-button v-if="sourcesModal.editingId !== null" quaternary @click="resetSourceForm">取消编辑</n-button>
          <n-button type="primary" :loading="sourcesModal.saving" @click="saveSource">
            <template #icon><Plus :size="14" /></template>
            {{ sourcesModal.editingId === null ? '添加商店源' : '保存修改' }}
          </n-button>
        </n-space>
      </n-card>
    </n-modal>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.sw-filter-card {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 10px 12px;
  margin-bottom: 12px;
}
.sw-pills {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.pill-btn {
  height: 27px;
  padding: 0 11px;
  border-radius: 999px;
  border: 1px solid var(--ws-border);
  background: var(--ws-bg-soft);
  color: var(--ws-text-2);
  font-size: 12px;
  cursor: pointer;
  transition: all 0.12s;
}
.pill-btn:hover {
  border-color: var(--ws-primary);
  color: var(--ws-text);
}
.pill-btn.active {
  border-color: var(--ws-primary);
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  font-weight: 600;
}
.svc-head {
  display: flex;
  align-items: center;
  gap: 10px;
}
.svc-badge {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  color: #fff;
  font-size: 15px;
  font-weight: 700;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
}
.svc-title-wrap {
  min-width: 0;
}
.svc-name-row {
  display: flex;
  align-items: center;
  gap: 7px;
  font-weight: 600;
  font-size: 14px;
}
.svc-desc {
  font-size: 11.5px;
  font-weight: 400;
  line-height: 1.3;
  margin-top: 1px;
}
.store-head {
  display: flex;
  align-items: center;
  gap: 8px;
}
.svc-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 12px;
}
.store-card .app-title {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.app-desc {
  font-size: 12.5px;
  line-height: 1.5;
  min-height: 36px;
}
.svc-line {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  font-size: 13px;
  padding: 4px 0;
}
.svc-line > .ws-muted {
  flex-shrink: 0;
  white-space: nowrap;
}
.svc-line > .ws-mono {
  text-align: right;
  word-break: break-word;
  min-width: 0;
}
.svc-line-versions {
  align-items: flex-start;
}
.node-ver-tags {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 4px;
  min-width: 0;
}
.node-ver-tag {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.node-ver-del {
  border: none;
  background: transparent;
  color: inherit;
  opacity: 0.65;
  cursor: pointer;
  padding: 0 2px;
  line-height: 1;
  font-size: 13px;
  margin-left: 2px;
}
.node-ver-del:hover {
  opacity: 1;
  color: #ef4444;
}
.script-pre {
  margin: 0;
  padding: 10px 12px;
  border-radius: 6px;
  border: 1px solid rgba(128, 128, 128, 0.25);
  background: rgba(128, 128, 128, 0.08);
  font-size: 12px;
  line-height: 1.45;
  max-height: 360px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.mod-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
  gap: 8px 12px;
  width: 100%;
}
.mod-item {
  min-width: 0;
}
.mod-desc {
  font-size: 12px;
  line-height: 1.4;
  margin-top: 2px;
  padding-left: 24px;
}
</style>

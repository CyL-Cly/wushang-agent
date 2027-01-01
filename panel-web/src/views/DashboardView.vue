<script setup lang="ts">
import { useAuthStore } from '../stores/auth'
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { NAlert, NButton, NIcon, NPopover, NRadioButton, NRadioGroup, NSelect, NTag, useMessage } from 'naive-ui'
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Boxes,
  CalendarClock,
  Check,
  ChevronDown,
  Clock,
  Copy,
  Database,
  Folder,
  Globe,
  HardDrive,
  ListTodo,
  MonitorSmartphone,
  Package,
  Play,
  RefreshCw,
  RotateCw,
  ScrollText,
  Server,
  Shield,
  ShieldCheck,
  Square,
  SquareTerminal,
  StickyNote,
} from 'lucide-vue-next'
import { api, type OverviewData } from '../api'
import { backupApi, certApi, cronApi, dockerApi, securityApi, softwareApi } from '../api/modules'
import { apiUrl, errorMessage, formatBytes, formatDuration, formatRate, formatTime } from '../api/client'
import { useThemeStore } from '../stores/theme'
import { useTaskStore } from '../stores/tasks'
import { panelDiagnostics, summarizePanelHealth } from '../utils/panelHealth'
import { countTasks } from '../utils/taskCenter'
import CircleGauge from '../components/CircleGauge.vue'
import TrendChart, { type TrendSeries } from '../components/TrendChart.vue'

const router = useRouter()
const theme = useThemeStore()
const tasks = useTaskStore()
const message = useMessage()

const REFRESH_KEY = 'wushang.dash.interval'
const auth = useAuthStore()
const PINNED_KEY = 'wushang.home.pinned'
const MEMO_KEY = 'wushang.server.memo'

const data = ref<OverviewData | null>(null)
const loading = ref(false)
const error = ref('')
const updatedAt = ref(0)
const diagnostics = ref(panelDiagnostics())
let diagnosticsAt = 0
const health = ref(summarizePanelHealth(null, null))
const taskCounts = computed(() => tasks.loadedAt && !tasks.error ? countTasks(tasks.items) : null)
const refreshInterval = ref<number>(readRefreshInterval())
const chartTab = ref<'net' | 'io' | 'sys'>('net')
const selectedIface = ref<string>('__all__')

// 异步摘要（仅首次进入和手动刷新时静默获取，不参与 3s 轮询）
const summary = reactive({
  software: null as Record<string, any> | null,
  cronEnabled: 0,
  cronTotal: 0,
  cronLoaded: false,
  dockerInstalled: false,
  dockerStopped: false,
  dockerRunning: 0,
  dockerTotal: 0,
  dockerLoaded: false,
  fwEnabled: false,
  fwLoaded: false,
  secRiskHigh: 0,
  actingId: '',
})

const pinnedIds = ref<string[]>(loadPinned())
const memo = ref(loadMemo())
const memoSavedAt = ref('')
let memoTimer: number | null = null
let timer: number | null = null
let busy = false

const CORE_SW = [
  { id: 'openresty', name: 'OpenResty', color: '#16a34a', route: '/sites/webserver?server=openresty' },
  { id: 'nginx', name: 'Nginx', color: '#15803d', route: '/sites/webserver?server=nginx' },
  { id: 'redis', name: 'Redis', color: '#dc2626', route: '/software?app=redis' },
  { id: 'docker', name: 'Docker', color: '#2563eb', route: '/docker' },
  { id: 'nodejs', name: 'Node.js', color: '#65a30d', route: '/software?app=nodejs' },
]

function readRefreshInterval(): number {
  try {
    const v = localStorage.getItem(REFRESH_KEY)
    if (v !== null) {
      const n = Number(v)
      if ([0, 2000, 3000, 5000].includes(n)) return n
    }
  } catch {
    // ignore
  }
  return 3000
}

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

function loadMemo(): string {
  try {
    return localStorage.getItem(MEMO_KEY) || ''
  } catch {
    return ''
  }
}

function onMemoInput() {
  memoSavedAt.value = '保存中…'
  if (memoTimer !== null) window.clearTimeout(memoTimer)
  memoTimer = window.setTimeout(() => {
    try {
      localStorage.setItem(MEMO_KEY, memo.value)
      memoSavedAt.value = '已自动保存'
    } catch {
      memoSavedAt.value = ''
    }
  }, 450)
}

function setRefreshInterval(ms: number) {
  refreshInterval.value = ms
  try {
    localStorage.setItem(REFRESH_KEY, String(ms))
  } catch {
    // ignore
  }
  restartTimer()
}

function restartTimer() {
  if (timer !== null) {
    window.clearInterval(timer)
    timer = null
  }
  if (refreshInterval.value > 0) {
    timer = window.setInterval(tick, refreshInterval.value)
  }
}

async function refresh(manual = false) {
  if (busy) return
  busy = true
  if (manual) loading.value = true
  try {
    const sample = auth.isAdmin && (manual || Date.now() - diagnosticsAt >= 60_000)
    const r = await api.overview(sample)
    if (sample) {
      diagnostics.value = panelDiagnostics(r.diagnostics)
      diagnosticsAt = Date.now()
    }
    data.value = r
    error.value = ''
    updatedAt.value = Date.now()
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    busy = false
    loading.value = false
  }
}

watch(() => tasks.newSuccesses, () => void refreshSummaries())

async function refreshSummaries() {
  if (!auth.isAdmin) return
  const [swRes, certRes, cronRes, dockerRes, secRes, backupRes] = await Promise.allSettled([
    softwareApi.list(),
    certApi.list(),
    cronApi.list(),
    dockerApi.overview(),
    securityApi.overview(),
    backupApi.list(),
  ])
  if (swRes.status === 'fulfilled' && swRes.value) {
    summary.software = swRes.value
  }
  health.value = summarizePanelHealth(
    backupRes.status === 'fulfilled' ? backupRes.value : null,
    certRes.status === 'fulfilled' ? certRes.value : null,
  )
  if (cronRes.status === 'fulfilled' && Array.isArray(cronRes.value)) {
    summary.cronLoaded = true
    summary.cronTotal = cronRes.value.length
    summary.cronEnabled = cronRes.value.filter((j) => j.enabled).length
  }
  if (dockerRes.status === 'fulfilled' && dockerRes.value) {
    summary.dockerLoaded = true
    summary.dockerInstalled = !!dockerRes.value.installed
    const { info, running, total, containers_running, containers_total, containers } = dockerRes.value
    summary.dockerStopped = running === false
    summary.dockerRunning = Number(info?.running ?? containers_running ?? (typeof running === 'number' ? running : 0))
    summary.dockerTotal = Number(info?.containers ?? total ?? containers_total ?? containers ?? 0)
  }
  if (secRes.status === 'fulfilled' && secRes.value) {
    summary.fwLoaded = true
    summary.fwEnabled = !!(secRes.value.firewall_active ?? secRes.value.firewall_enabled ?? secRes.value.firewall?.active ?? secRes.value.ufw?.active)
    summary.secRiskHigh = Number(secRes.value.high || 0)
  }
}

async function actSoftware(id: string, action: 'start' | 'stop' | 'restart') {
  if (summary.actingId) return
  summary.actingId = `${id}:${action}`
  try {
    const r = await softwareApi.action(id, action)
    if (r.ok) message.success('操作完成')
    else message.warning(r.output || '操作未成功')
    const sw = await softwareApi.list()
    summary.software = sw
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  } finally {
    summary.actingId = ''
  }
}

function tick() {
  if (document.hidden) return
  void refresh()
}

function onVisibility() {
  if (!document.hidden) void refresh()
}

function onManualRefresh() {
  pinnedIds.value = loadPinned()
  void refresh(true)
  void refreshSummaries()
}

onMounted(() => {
  void refresh(true)
  void refreshSummaries()
  restartTimer()
  document.addEventListener('visibilitychange', onVisibility)
  window.addEventListener('ws:refresh', onManualRefresh)
})

onBeforeUnmount(() => {
  if (timer !== null) window.clearInterval(timer)
  if (memoTimer !== null) window.clearTimeout(memoTimer)
  if (copiedIpTimer !== null) window.clearTimeout(copiedIpTimer)
  document.removeEventListener('visibilitychange', onVisibility)
  window.removeEventListener('ws:refresh', onManualRefresh)
})

const host = computed(() => data.value?.host)
const cpu = computed(() => data.value?.cpu)
const mem = computed(() => data.value?.mem)
const net = computed(() => data.value?.net)
const io = computed(() => data.value?.io)
const disks = computed(() => data.value?.disks || [])
const counts = computed(() => data.value?.counts || { sites: 0, sites_enabled: 0 })
const chart = computed(() => data.value?.chart || { cpu: [], mem: [], net_in: [], net_out: [], t: [] })

function pct(v: number | undefined | null): number {
  const x = Number(v || 0)
  return Math.max(0, Math.min(100, isFinite(x) ? x : 0))
}
function fixed(v: number | undefined | null, digits = 1): string {
  return Number(v || 0).toFixed(digits)
}

const cores = computed(() => Math.max(1, Number(cpu.value?.cores ?? host.value?.cores ?? 1)))
const load1 = computed(() => Number(cpu.value?.load?.[0] || 0))
const loadAvgText = computed(() => [0, 1, 2].map((i) => fixed(cpu.value?.load?.[i], 2)).join(' / '))
const loadPct = computed(() => Math.min(100, (load1.value / cores.value) * 100))
const loadStatusText = computed(() => {
  if (loadPct.value >= 95) return '负载过高'
  if (loadPct.value >= 80) return '负载较高'
  if (loadPct.value >= 50) return '运行正常'
  return '运行流畅'
})

const memUsedPct = computed(() => pct(mem.value?.percent))
const swapPct = computed(() =>
  mem.value?.swap_total ? pct((Number(mem.value.swap_used) * 100) / Number(mem.value.swap_total)) : 0,
)

const ifaceOptions = computed(() => [
  { label: '全部网卡', value: '__all__' },
  ...(net.value?.interfaces || []).map((i) => ({ label: i.name, value: i.name })),
])

const activeNetStats = computed(() => {
  if (selectedIface.value === '__all__') {
    return {
      up: net.value?.up || 0,
      down: net.value?.down || 0,
      totalUp: net.value?.total_up || 0,
      totalDown: net.value?.total_down || 0,
    }
  }
  const found = (net.value?.interfaces || []).find((i) => i.name === selectedIface.value)
  if (!found) return { up: 0, down: 0, totalUp: 0, totalDown: 0 }
  return {
    up: found.tx_speed || 0,
    down: found.rx_speed || 0,
    totalUp: found.tx || 0,
    totalDown: found.rx || 0,
  }
})

const netSeries = computed<TrendSeries[]>(() => [
  { name: '上行', data: chart.value.net_out || [], color: '#f97316' },
  { name: '下行', data: chart.value.net_in || [], color: '#2563eb' },
])
const cpuSeries = computed<TrendSeries[]>(() => [
  { name: 'CPU', data: chart.value.cpu || [], color: theme.primary },
  { name: '内存', data: chart.value.mem || [], color: '#8b5cf6' },
])

const homeSoftware = computed(() => {
  const sw = summary.software
  if (!sw) return []
  const list = CORE_SW.map((def) => {
    const info = sw[def.id]
    return { ...def, info }
  }).filter((item) => item.info)

  if (pinnedIds.value.length > 0) {
    return list.filter((item) => pinnedIds.value.includes(item.id))
  }
  return list.filter((item) => item.info?.installed)
})

async function copyText(text: string, label: string): Promise<boolean> {
  if (!text) return false
  try {
    await navigator.clipboard.writeText(text)
    message.success(`已复制${label}`)
    return true
  } catch {
    try {
      const textarea = document.createElement('textarea')
      textarea.value = text
      textarea.setAttribute('readonly', '')
      textarea.style.position = 'fixed'
      textarea.style.opacity = '0'
      textarea.style.pointerEvents = 'none'
      document.body.appendChild(textarea)
      textarea.select()
      const ok = document.execCommand('copy')
      document.body.removeChild(textarea)
      if (ok) {
        message.success(`已复制${label}`)
        return true
      }
    } catch {
      // fall through
    }
    message.info(text)
    return false
  }
}

async function copyAddress() {
  const url = window.location.origin + apiUrl('/')
  await copyText(url, '面板地址')
}

interface IpEntry {
  ip: string
  tag: string
  isPublic: boolean
}

function isIgnoredHostIp(raw: string): boolean {
  const trimmed = raw.trim()
  if (!trimmed) return true
  const ip = trimmed.split('%')[0].toLowerCase()
  if (!ip) return true
  if (ip === '::1' || ip === '0:0:0:0:0:0:0:1' || ip === '::' || ip === '0:0:0:0:0:0:0:0') return true
  if (/^fe[89ab][0-9a-f]:/.test(ip)) return true
  if (/^::ffff:127\./.test(ip)) return true
  if (/^127\./.test(ip)) return true
  if (/^0\./.test(ip)) return true
  if (/^169\.254\./.test(ip)) return true
  return false
}

function classifyIpTag(ip: string): { tag: string; isPublic: boolean } {
  if (ip.includes(':')) return { tag: 'IPv6', isPublic: false }
  const parts = ip.split('.').map((p) => Number(p))
  if (parts.length === 4 && parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
    const [a, b] = parts
    if (
      a === 10 ||
      (a === 192 && b === 168) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return { tag: '内网', isPublic: false }
    }
  }
  return { tag: '公网', isPublic: true }
}

const ipEntries = computed<IpEntry[]>(() => {
  const entries: IpEntry[] = []
  const seen = new Set<string>()
  const pub = host.value?.public_ip?.trim() || ''
  if (pub && !isIgnoredHostIp(pub)) {
    seen.add(pub)
    entries.push({ ip: pub, tag: '公网', isPublic: true })
  }
  for (const raw of host.value?.ips || []) {
    const ip = raw.trim()
    if (!ip || isIgnoredHostIp(ip) || seen.has(ip)) continue
    seen.add(ip)
    const { tag, isPublic } = classifyIpTag(ip)
    entries.push({ ip, tag, isPublic })
  }
  return entries
})

const primaryIp = computed(() => ipEntries.value[0]?.ip || '')
const extraIpCount = computed(() => Math.max(0, ipEntries.value.length - 1))

const copiedIp = ref('')
let copiedIpTimer: number | null = null

async function copyIp(ip: string) {
  if (!ip) return
  await copyText(ip, ` IP：${ip}`)
  copiedIp.value = ip
  if (copiedIpTimer !== null) window.clearTimeout(copiedIpTimer)
  copiedIpTimer = window.setTimeout(() => {
    copiedIp.value = ''
    copiedIpTimer = null
  }, 1500)
}

const quickActions = [
  { key: 'sites', label: '网站管理', desc: '建站与配置', icon: Globe, run: () => router.push('/sites') },
  { key: 'files', label: '文件管理', desc: '浏览与编辑', icon: Folder, run: () => router.push('/files') },
  { key: 'terminal', label: '本机终端', desc: 'Shell 命令行', icon: SquareTerminal, run: () => router.push('/terminal') },
  { key: 'ssl', label: 'SSL 证书', desc: '签发与部署', icon: ShieldCheck, run: () => router.push('/ssl/certificates') },
  { key: 'software', label: '软件商店', desc: '安装与管理', icon: Package, run: () => router.push('/software') },
  { key: 'logs', label: '日志查看', desc: '访问与系统', icon: ScrollText, run: () => router.push('/logs') },
]
</script>

<template>
  <div class="ws-page dash-page">
    <n-alert v-if="error" type="warning" :show-icon="true" class="dash-alert" closable @close="error = ''">
      {{ error }}
    </n-alert>

    <!-- 1. 顶部紧凑系统信息条 -->
    <section class="ws-card sys-bar">
      <div class="sys-left">
        <div class="sys-badge" :style="{ background: theme.palette.gradient }">
          <n-icon :component="Server" :size="18" />
        </div>
        <div class="sys-meta">
          <div class="sys-line-1">
            <span class="sys-host">{{ host?.hostname || '加载中…' }}</span>
            <n-tag size="tiny" :bordered="false" type="success">{{ host?.os || 'Linux' }}</n-tag>
            <n-tag size="tiny" :bordered="false">{{ host?.arch || '-' }}</n-tag>
            <n-tag v-if="host?.kernel" size="tiny" :bordered="false" class="sys-kernel">内核 {{ host.kernel }}</n-tag>
          </div>
          <div class="sys-line-2 ws-muted">
            <n-popover
              v-if="ipEntries.length > 0"
              trigger="hover"
              placement="bottom-start"
              :delay="80"
              :duration="180"
              :show-arrow="false"
              style="padding: 6px"
            >
              <template #trigger>
                <button type="button" class="ip-chip ws-mono" @click="copyIp(primaryIp)">
                  <n-icon :component="MonitorSmartphone" :size="12" />
                  <span>{{ primaryIp }}</span>
                  <span v-if="extraIpCount > 0" class="ip-more">+{{ extraIpCount }}</span>
                  <n-icon v-if="extraIpCount > 0" :component="ChevronDown" :size="11" class="ip-caret" />
                </button>
              </template>
              <div class="ip-dropdown">
                <div class="ip-dropdown-head">
                  <span>服务器 IP（{{ ipEntries.length }}）</span>
                  <button
                    v-if="ipEntries.length > 1"
                    type="button"
                    class="ip-copy-all"
                    @click.stop="copyText(ipEntries.map((item) => item.ip).join('\n'), '全部 IP')"
                  >
                    复制全部
                  </button>
                </div>
                <div class="ip-dropdown-list">
                  <button
                    v-for="item in ipEntries"
                    :key="item.ip"
                    type="button"
                    class="ip-dropdown-item"
                    :class="{ copied: copiedIp === item.ip }"
                    @click.stop="copyIp(item.ip)"
                  >
                    <span class="ip-dropdown-addr ws-mono">{{ item.ip }}</span>
                    <span class="ip-dropdown-meta">
                      <span class="ip-dropdown-tag" :class="{ pub: item.isPublic }">{{ item.tag }}</span>
                      <n-icon :component="copiedIp === item.ip ? Check : Copy" :size="12" class="ip-dropdown-copy" />
                    </span>
                  </button>
                </div>
              </div>
            </n-popover>
            <span v-if="primaryIp" class="sys-sep">·</span>
            <span class="sys-inline"><n-icon :component="Clock" :size="12" /> 运行 {{ formatDuration(host?.uptime) }}</span>
            <span v-if="updatedAt" class="sys-sep">·</span>
            <span v-if="updatedAt" class="ws-num">更新 {{ formatTime(updatedAt / 1000) }}</span>
          </div>
        </div>
      </div>

      <div class="sys-right">
        <n-button size="tiny" secondary @click="copyAddress">
          <template #icon><n-icon :component="Copy" :size="13" /></template>
          复制地址
        </n-button>
        <n-radio-group :value="refreshInterval" size="small" class="refresh-group" @update:value="setRefreshInterval">
          <n-radio-button :value="2000">2s</n-radio-button>
          <n-radio-button :value="3000">3s</n-radio-button>
          <n-radio-button :value="5000">5s</n-radio-button>
          <n-radio-button :value="0">暂停</n-radio-button>
        </n-radio-group>
        <n-button size="small" secondary :loading="loading" @click="onManualRefresh">
          <template #icon><n-icon :component="RefreshCw" :size="14" /></template>
          刷新
        </n-button>
      </div>
    </section>

    <!-- 2. 「状态」环形仪表盘区块（宝塔标志性设计） -->
    <section class="ws-card dash-section">
      <div class="section-head">
        <span class="section-title">状态</span>
        <span v-if="auth.isAdmin" class="ws-muted section-sub">点击磁盘环形盘可直接打开对应目录</span>
      </div>
      <div class="gauge-grid">
        <CircleGauge
          :percentage="loadPct"
          label="负载状态"
          :status-text="loadStatusText"
          :subtext="loadAvgText"
          :tooltip="`1 / 5 / 15 分钟平均负载：${loadAvgText}\nCPU 核心数：${cores} 核\n当前进程数：${cpu?.processes ?? '-'}`"
        />
        <CircleGauge
          :percentage="pct(cpu?.usage)"
          label="CPU"
          :subtext="`${cpu?.cores ?? host?.cores ?? '-'} 核心`"
          :tooltip="`CPU 使用率：${fixed(cpu?.usage)}%\n核心数：${cores} 核\n型号：${host?.cpu_model || '-'}`"
        />
        <CircleGauge
          :percentage="memUsedPct"
          label="内存"
          :subtext="`${formatBytes(mem?.used)} / ${formatBytes(mem?.total)}`"
          :tooltip="`已用：${formatBytes(mem?.used)} / 总量：${formatBytes(mem?.total)}\n可用：${formatBytes(mem?.available)} · 缓存：${formatBytes(mem?.cached)}\nSwap：${mem?.swap_total ? formatBytes(mem.swap_used) + ' / ' + formatBytes(mem.swap_total) + ' (' + fixed(swapPct) + '%)' : '未启用'}`"
        />
        <CircleGauge
          v-for="d in disks"
          :key="d.mount"
          :percentage="pct(d.percent)"
          :label="d.mount"
          :subtext="`${formatBytes(d.used)} / ${formatBytes(d.total)}`"
          :tooltip="`挂载点：${d.mount}\n设备：${d.device} (${d.fs || '-'})\n已用：${formatBytes(d.used)} / 可用：${formatBytes(d.avail)}`"
          :clickable="auth.isAdmin"
          @click="auth.isAdmin && router.push({ path: '/files', query: { path: d.mount } })"
        />
      </div>
    </section>

    <!-- 3. 「概览」6 宫格资源计数条 -->
    <section v-if="auth.isAdmin" class="overview-grid">
      <button class="ws-card ov-card" @click="router.push('/sites')">
        <div class="ov-icon" style="color: #20a53a; background: rgba(32, 165, 58, 0.12)"><n-icon :component="Globe" :size="18" /></div>
        <div class="ov-body">
          <div class="ov-label ws-muted">网站</div>
          <div class="ov-val ws-num">{{ counts.sites }}</div>
          <div class="ov-sub ws-muted">运行中 {{ counts.sites_enabled }}</div>
        </div>
      </button>

      <button class="ws-card ov-card" @click="router.push('/ssl/certificates')">
        <div class="ov-icon" style="color: #0891b2; background: rgba(8, 145, 178, 0.12)"><n-icon :component="ShieldCheck" :size="18" /></div>
        <div class="ov-body">
          <div class="ov-label ws-muted">SSL 证书</div>
          <div class="ov-val ws-num">{{ health.certs?.issued ?? '-' }}</div>
          <div class="ov-sub">
            <span v-if="health.certs?.expired" class="ov-err">{{ health.certs.expired }} 个已过期</span>
            <span v-else-if="health.certs?.failed" class="ov-err">{{ health.certs.failed }} 个签发或续期失败</span>
            <span v-else-if="health.certs?.expiring" class="ov-warn">{{ health.certs.expiring }} 个即将过期</span>
            <span v-else class="ws-muted">{{ health.certs?.issued ? '已签发' : '点击管理' }}</span>
          </div>
        </div>
      </button>

      <router-link class="ws-card ov-card" :to="summary.dockerLoaded && !summary.dockerInstalled ? '/software?app=docker' : '/docker'">
        <div class="ov-icon" style="color: #2563eb; background: rgba(37, 99, 235, 0.12)"><n-icon :component="Boxes" :size="18" /></div>
        <div class="ov-body">
          <div class="ov-label ws-muted">Docker 容器</div>
          <div class="ov-val ws-num">{{ summary.dockerInstalled && !summary.dockerStopped ? `${summary.dockerRunning}/${summary.dockerTotal}` : '-' }}</div>
          <div v-if="summary.dockerLoaded && !summary.dockerInstalled" class="ov-sub ws-link">未安装 · 去安装</div>
          <div v-else class="ov-sub ws-muted">{{ !summary.dockerLoaded ? '点击查看' : summary.dockerStopped ? '服务未运行' : '运行中 / 总数' }}</div>
        </div>
      </router-link>

      <button class="ws-card ov-card" @click="router.push('/cron')">
        <div class="ov-icon" style="color: #7c3aed; background: rgba(124, 58, 237, 0.12)"><n-icon :component="CalendarClock" :size="18" /></div>
        <div class="ov-body">
          <div class="ov-label ws-muted">计划任务</div>
          <div class="ov-val ws-num">{{ summary.cronLoaded ? summary.cronEnabled : '-' }}</div>
          <div class="ov-sub ws-muted">{{ summary.cronLoaded ? `共 ${summary.cronTotal} 项` : '点击管理' }}</div>
        </div>
      </button>

      <button class="ws-card ov-card" @click="router.push('/security')">
        <div class="ov-icon" style="color: #d97706; background: rgba(217, 119, 6, 0.12)"><n-icon :component="Shield" :size="18" /></div>
        <div class="ov-body">
          <div class="ov-label ws-muted">安全防护</div>
          <div class="ov-val">{{ summary.fwLoaded ? (summary.fwEnabled ? '已开启' : '未开启') : '-' }}</div>
          <div class="ov-sub" :class="summary.secRiskHigh > 0 ? 'ov-err' : 'ws-muted'">
            {{ summary.secRiskHigh > 0 ? `${summary.secRiskHigh} 项高风险` : '防火墙状态' }}
          </div>
        </div>
      </button>

      <button class="ws-card ov-card" @click="tasks.openTaskCenter()">
        <div class="ov-icon" style="color: #475569; background: rgba(100, 116, 139, 0.12)"><n-icon :component="ListTodo" :size="18" /></div>
        <div class="ov-body">
          <div class="ov-label ws-muted">后台任务</div>
          <div class="ov-val ws-num">{{ tasks.activeCount }}</div>
          <div class="ov-sub ws-muted">共 {{ tasks.items.length }} 条记录</div>
        </div>
      </button>
    </section>

    <section v-if="auth.isAdmin" class="ws-card dash-section" aria-labelledby="health-title">
      <div class="section-head health-head">
        <div id="health-title" class="section-title">运行健康与备份建议</div>
        <div class="health-line">
          <span>面板备份 <strong class="ws-num">{{ health.backupCount ?? '—' }}</strong> 份</span>
          <span v-if="health.backupCount === 0" class="ws-muted">建议备份数据库与配置，并下载留存。</span>
          <n-button size="small" :type="health.backupCount === 0 ? 'primary' : 'default'" @click="router.push('/backup')">
            {{ health.backupCount === 0 ? '立即创建备份' : '管理备份' }}
          </n-button>
        </div>
      </div>
      <div class="health-line health-groups ws-num">
        <div class="health-line">
          <router-link class="ws-link" to="/ssl/certificates">证书</router-link>
          <span v-if="health.certs?.expired" class="ov-err">过期 {{ health.certs.expired }}</span>
          <span :class="{ 'ov-warn': health.certs?.expiring }" title="剩余有效期不足 30 天">临期 {{ health.certs?.expiring ?? '—' }}</span>
          <span :class="{ 'ov-err': health.certs?.failed }">签发或续期失败 {{ health.certs?.failed ?? '—' }}</span>
          <span :class="{ 'ov-warn': diagnostics.cooldown }">冷却中 {{ diagnostics.cooldown ?? '—' }}</span>
        </div>
        <div class="health-line">
          <n-button text type="primary" size="small" @click="tasks.openTaskCenter()">后台任务</n-button>
          <span>活跃 {{ taskCounts?.active ?? '—' }}</span>
          <span :class="{ 'ov-err': taskCounts?.failed }" title="与任务中心一致，包含已中断的任务">失败 {{ taskCounts?.failed ?? '—' }}</span>
        </div>
      </div>
      <div class="health-line health-metrics ws-muted ws-num">
        <span v-if="diagnostics.db !== null">数据库 {{ formatBytes(diagnostics.db, 1) }}</span>
        <span v-if="diagnostics.wal !== null">WAL {{ formatBytes(diagnostics.wal, 1) }}</span>
        <span v-if="diagnostics.rows !== null">监控记录 {{ diagnostics.rows.toLocaleString() }} 条</span>
        <span v-if="diagnostics.rss !== null" title="面板进程当前占用的常驻内存">面板 RSS {{ formatBytes(diagnostics.rss, 1) }}</span>
      </div>
    </section>

    <!-- 4. 双栏主体区 -->
    <div class="main-grid" :style="auth.isAdmin ? {} : { gridTemplateColumns: '1fr' }">
      <!-- 左栏：实时流量 / 磁盘 IO / CPU&内存 趋势图 -->
      <section class="ws-card dash-section chart-card">
        <div class="chart-head">
          <div class="chart-tabs" role="tablist">
            <button
              role="tab"
              :aria-selected="chartTab === 'net'"
              class="chart-tab-btn"
              :class="{ active: chartTab === 'net' }"
              @click="chartTab = 'net'"
            >
              流量
            </button>
            <button
              role="tab"
              :aria-selected="chartTab === 'io'"
              class="chart-tab-btn"
              :class="{ active: chartTab === 'io' }"
              @click="chartTab = 'io'"
            >
              磁盘 IO
            </button>
            <button
              role="tab"
              :aria-selected="chartTab === 'sys'"
              class="chart-tab-btn"
              :class="{ active: chartTab === 'sys' }"
              @click="chartTab = 'sys'"
            >
              CPU / 内存
            </button>
          </div>
          <div class="chart-head-right">
            <n-select
              v-if="chartTab === 'net'"
              v-model:value="selectedIface"
              :options="ifaceOptions"
              size="tiny"
              style="width: 136px"
            />
            <n-button size="tiny" quaternary @click="router.push('/monitor')">
              <template #icon><n-icon :component="Activity" :size="13" /></template>
              历史监控
            </n-button>
          </div>
        </div>

        <template v-if="chartTab === 'net'">
          <div class="kpi-strip">
            <div class="kpi-item">
              <div class="kpi-label ws-muted"><n-icon :component="ArrowUp" :size="13" class="up" /> 上行速度</div>
              <div class="kpi-val up ws-num">{{ formatRate(activeNetStats.up) }}</div>
            </div>
            <div class="kpi-item">
              <div class="kpi-label ws-muted"><n-icon :component="ArrowDown" :size="13" class="down" /> 下行速度</div>
              <div class="kpi-val down ws-num">{{ formatRate(activeNetStats.down) }}</div>
            </div>
            <div class="kpi-item">
              <div class="kpi-label ws-muted">累计上传</div>
              <div class="kpi-val ws-num">{{ formatBytes(activeNetStats.totalUp) }}</div>
            </div>
            <div class="kpi-item">
              <div class="kpi-label ws-muted">累计下载</div>
              <div class="kpi-val ws-num">{{ formatBytes(activeNetStats.totalDown) }}</div>
            </div>
          </div>
          <TrendChart :series="netSeries" :times="chart.t" mode="rate" :dark="theme.isDark" :height="250" />
        </template>

        <template v-else-if="chartTab === 'io'">
          <div class="kpi-strip">
            <div class="kpi-item">
              <div class="kpi-label ws-muted">实时读取</div>
              <div class="kpi-val ws-num" style="color: #0ea5e9">{{ formatRate(io?.read) }}</div>
            </div>
            <div class="kpi-item">
              <div class="kpi-label ws-muted">实时写入</div>
              <div class="kpi-val ws-num" style="color: #f97316">{{ formatRate(io?.write) }}</div>
            </div>
            <div class="kpi-item">
              <div class="kpi-label ws-muted">累计读取</div>
              <div class="kpi-val ws-num">{{ formatBytes(io?.read_total) }}</div>
            </div>
            <div class="kpi-item">
              <div class="kpi-label ws-muted">累计写入</div>
              <div class="kpi-val ws-num">{{ formatBytes(io?.write_total) }}</div>
            </div>
          </div>
          <div class="disk-list">
            <div v-for="d in disks" :key="d.mount" class="disk-row" @click="auth.isAdmin && router.push({ path: '/files', query: { path: d.mount } })">
              <div class="disk-row-left">
                <n-icon :component="HardDrive" :size="15" class="ws-muted" />
                <span class="ws-mono disk-row-mount">{{ d.mount }}</span>
                <span class="ws-muted disk-row-dev">{{ d.device }} ({{ d.fs || '-' }})</span>
              </div>
              <div class="disk-row-right ws-num">
                <span class="ws-muted">{{ formatBytes(d.used) }} / {{ formatBytes(d.total) }}</span>
                <n-tag size="tiny" :bordered="false" :type="pct(d.percent) >= 90 ? 'error' : pct(d.percent) >= 75 ? 'warning' : 'success'">
                  {{ fixed(d.percent) }}%
                </n-tag>
              </div>
            </div>
            <div v-if="!disks.length" class="ws-muted empty-inline">暂无磁盘分区数据</div>
          </div>
        </template>

        <template v-else>
          <div class="kpi-strip">
            <div class="kpi-item">
              <div class="kpi-label ws-muted">CPU 使用率</div>
              <div class="kpi-val ws-num" :style="{ color: theme.primary }">{{ fixed(cpu?.usage) }}%</div>
            </div>
            <div class="kpi-item">
              <div class="kpi-label ws-muted">内存占用</div>
              <div class="kpi-val ws-num" style="color: #8b5cf6">{{ fixed(mem?.percent) }}%</div>
            </div>
            <div class="kpi-item">
              <div class="kpi-label ws-muted">进程数</div>
              <div class="kpi-val ws-num">{{ cpu?.processes ?? '-' }}</div>
            </div>
            <div class="kpi-item">
              <div class="kpi-label ws-muted">Swap</div>
              <div class="kpi-val ws-num">{{ mem?.swap_total ? `${fixed(swapPct)}%` : '未启用' }}</div>
            </div>
          </div>
          <TrendChart :series="cpuSeries" :times="chart.t" mode="percent" :dark="theme.isDark" :height="250" />
        </template>
      </section>

      <!-- 右栏：首页软件 + 快捷入口与备忘录 -->
      <div v-if="auth.isAdmin" class="side-col">
        <section class="ws-card dash-section">
          <div class="section-head">
            <span class="section-title">首页软件</span>
            <n-button size="tiny" quaternary @click="router.push('/software')">软件商店 →</n-button>
          </div>
          <div v-if="homeSoftware.length" class="sw-grid">
            <div v-for="item in homeSoftware" :key="item.id" class="sw-tile">
              <router-link class="sw-tile-top" :to="item.info.installed ? item.route : { path: '/software', query: { app: item.id } }">
                <div class="sw-badge" :style="{ background: item.color }">{{ item.name.slice(0, 1) }}</div>
                <div class="sw-info">
                  <div class="sw-name">
                    <span>{{ item.name }}</span>
                    <span v-if="item.info && 'running' in item.info" class="ws-status-dot" :class="item.info?.running ? 'ok' : 'off'" />
                  </div>
                  <div v-if="item.info.installed" class="ws-muted sw-ver ws-mono">{{ item.info.version || '已安装' }}</div>
                  <div v-else class="ws-link sw-ver">去安装</div>
                </div>
              </router-link>
              <div v-if="item.info?.installed && item.id !== 'nodejs'" class="sw-acts">
                <n-button
                  v-if="!item.info.running"
                  size="tiny"
                  quaternary
                  :loading="summary.actingId === `${item.id}:start`"
                  @click="actSoftware(item.id, 'start')"
                >
                  <template #icon><n-icon :component="Play" :size="12" /></template>启动
                </n-button>
                <template v-else>
                  <n-button
                    size="tiny"
                    quaternary
                    :loading="summary.actingId === `${item.id}:restart`"
                    @click="actSoftware(item.id, 'restart')"
                  >
                    <template #icon><n-icon :component="RotateCw" :size="12" /></template>重启
                  </n-button>
                  <n-button
                    size="tiny"
                    quaternary
                    :loading="summary.actingId === `${item.id}:stop`"
                    @click="actSoftware(item.id, 'stop')"
                  >
                    <template #icon><n-icon :component="Square" :size="12" /></template>停止
                  </n-button>
                </template>
              </div>
            </div>
          </div>
          <div v-else class="sw-empty">
            <n-icon :component="Database" :size="26" class="ws-muted" />
            <div class="ws-muted sw-empty-text">暂无固定到首页的已安装软件</div>
            <n-button size="small" type="primary" @click="router.push('/software')">前往软件商店部署</n-button>
          </div>
        </section>

        <section class="ws-card dash-section">
          <div class="section-head">
            <span class="section-title">快捷入口</span>
          </div>
          <div class="quick-grid">
            <button v-for="a in quickActions" :key="a.key" class="quick-item" @click="a.run">
              <div class="quick-icon"><n-icon :component="a.icon" :size="16" /></div>
              <div class="quick-text">
                <div class="quick-label">{{ a.label }}</div>
                <div class="ws-muted quick-desc">{{ a.desc }}</div>
              </div>
            </button>
          </div>
        </section>

        <section class="ws-card dash-section">
          <div class="section-head">
            <span class="section-title memo-title"><n-icon :component="StickyNote" :size="15" /> 服务器备忘录</span>
            <span v-if="memoSavedAt" class="ws-muted memo-saved">{{ memoSavedAt }}</span>
          </div>
          <textarea
            v-model="memo"
            class="memo-area"
            rows="3"
            placeholder="记录此服务器的用途、重要端口、维护备注…（自动保存在浏览器本地）"
            @input="onMemoInput"
          />
        </section>
      </div>
    </div>
  </div>
</template>

<style scoped>
.dash-page {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.dash-alert {
  margin-bottom: 0;
}

/* 1. 顶部系统信息条 */
.sys-bar {
  padding: 12px 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}
.sys-left {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}
.sys-badge {
  width: 38px;
  height: 38px;
  border-radius: 10px;
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
}
.sys-meta {
  min-width: 0;
}
.sys-line-1 {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.sys-host {
  font-size: 16px;
  font-weight: 700;
  line-height: 1.25;
}
.sys-line-2 {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  font-size: 12px;
  margin-top: 3px;
}
.sys-inline {
  display: inline-flex;
  align-items: center;
  gap: 3px;
}
.sys-sep {
  opacity: 0.45;
}
.ip-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 0 6px;
  height: 19px;
  border-radius: 4px;
  border: 1px solid var(--ws-border);
  background: var(--ws-bg-soft);
  color: var(--ws-text);
  font-size: 11.5px;
  cursor: pointer;
}
.ip-chip:hover {
  border-color: var(--ws-primary);
  color: var(--ws-primary);
}
.ip-more {
  color: var(--ws-text-2);
  font-size: 10.5px;
}
.ip-caret {
  color: var(--ws-text-2);
  opacity: 0.8;
}
.ip-dropdown {
  min-width: 220px;
  max-width: 320px;
}
.ip-dropdown-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 2px 6px 6px;
  margin-bottom: 4px;
  border-bottom: 1px solid var(--ws-border);
  font-size: 11.5px;
  color: var(--ws-text-2);
}
.ip-copy-all {
  padding: 0;
  border: 0;
  background: transparent;
  color: var(--ws-primary);
  font-size: 11.5px;
  cursor: pointer;
}
.ip-copy-all:hover {
  text-decoration: underline;
}
.ip-dropdown-list {
  max-height: 240px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.ip-dropdown-item {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 5px 8px;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--ws-text);
  font-size: 12px;
  text-align: left;
  cursor: pointer;
  transition: background-color 0.15s ease, color 0.15s ease;
}
.ip-dropdown-item:hover {
  background: var(--ws-bg-soft);
}
.ip-dropdown-item.copied {
  color: var(--ws-primary);
  background: var(--ws-primary-soft);
}
.ip-dropdown-addr {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.ip-dropdown-meta {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex: none;
}
.ip-dropdown-tag {
  padding: 0 5px;
  height: 17px;
  line-height: 17px;
  border-radius: 4px;
  font-size: 10.5px;
  background: var(--ws-bg-2);
  color: var(--ws-text-2);
}
.ip-dropdown-tag.pub {
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
}
.ip-dropdown-copy {
  color: var(--ws-text-2);
}
.ip-dropdown-item:hover .ip-dropdown-copy,
.ip-dropdown-item.copied .ip-dropdown-copy {
  color: var(--ws-primary);
}
.sys-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

/* 通用区块 */
.dash-section {
  padding: 14px 16px;
}
.section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 10px;
}
.section-title {
  font-size: 14px;
  font-weight: 700;
}
.section-sub {
  font-size: 12px;
}
.health-head {
  flex-wrap: wrap;
}
.health-line {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 14px;
  font-size: 13px;
}
.health-groups {
  column-gap: 28px;
}
.health-metrics:not(:empty) {
  margin-top: 6px;
  font-size: 12px;
}

/* 2. 环形仪表盘 */
.gauge-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(136px, 1fr));
  gap: 8px;
}

/* 3. 概览 6 宫格 */
.overview-grid {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
}
.ov-card {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px;
  text-align: left;
  cursor: pointer;
  color: var(--ws-text);
  font: inherit;
  transition: border-color 0.15s, transform 0.15s, box-shadow 0.15s;
}
.ov-card:hover {
  border-color: var(--ws-primary);
  transform: translateY(-1px);
  box-shadow: var(--ws-shadow-hover);
}
.ov-icon {
  width: 36px;
  height: 36px;
  border-radius: 9px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
}
.ov-body {
  min-width: 0;
}
.ov-label {
  font-size: 12px;
  line-height: 1.2;
}
.ov-val {
  font-size: 18px;
  font-weight: 700;
  line-height: 1.3;
  margin-top: 2px;
}
.ov-sub {
  font-size: 11px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.ov-warn {
  color: #d97706;
}
.ov-err {
  color: #ef4444;
}

/* 4. 双栏主体 */
.main-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr);
  gap: 12px;
  align-items: start;
}
.side-col {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}
.chart-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 12px;
  border-bottom: 1px solid var(--ws-border);
  flex-wrap: wrap;
}
.chart-tabs {
  display: flex;
  align-items: center;
  gap: 18px;
}
.chart-tab-btn {
  position: relative;
  border: none;
  background: transparent;
  padding: 6px 2px 9px;
  font: inherit;
  font-size: 13.5px;
  font-weight: 500;
  color: var(--ws-text-2);
  cursor: pointer;
  transition: color 0.15s;
}
.chart-tab-btn:hover {
  color: var(--ws-primary-hover);
}
.chart-tab-btn.active {
  color: var(--ws-primary);
  font-weight: 600;
}
.chart-tab-btn.active::after {
  content: '';
  position: absolute;
  left: 0;
  right: 0;
  bottom: -1px;
  height: 2px;
  border-radius: 2px;
  background: var(--ws-primary);
}
.chart-head-right {
  display: flex;
  align-items: center;
  gap: 6px;
  padding-bottom: 6px;
}
.kpi-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}
.kpi-item {
  background: var(--ws-bg-soft);
  border: 1px solid var(--ws-border);
  border-radius: 7px;
  padding: 9px 11px;
}
.kpi-label {
  display: flex;
  align-items: center;
  gap: 3px;
  font-size: 11.5px;
}
.kpi-val {
  font-size: 17px;
  font-weight: 700;
  margin-top: 3px;
  line-height: 1.2;
}
.up {
  color: #f97316;
}
.down {
  color: #2563eb;
}
.disk-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.disk-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 7px;
  background: var(--ws-bg-soft);
  border: 1px solid var(--ws-border);
  cursor: pointer;
  transition: border-color 0.15s;
}
.disk-row:hover {
  border-color: var(--ws-primary);
}
.disk-row-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.disk-row-mount {
  font-weight: 600;
  font-size: 13px;
}
.disk-row-dev {
  font-size: 11.5px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.disk-row-right {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
  flex: none;
}
.empty-inline {
  text-align: center;
  padding: 20px 0;
  font-size: 12.5px;
}

/* 首页软件 */
.sw-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(175px, 1fr));
  gap: 8px;
}
.sw-tile {
  border: 1px solid var(--ws-border);
  border-radius: 8px;
  background: var(--ws-bg-soft);
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.sw-tile-top {
  display: flex;
  align-items: center;
  gap: 9px;
  cursor: pointer;
}
.sw-badge {
  width: 32px;
  height: 32px;
  border-radius: 8px;
  color: #fff;
  font-weight: 700;
  font-size: 14px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
}
.sw-info {
  min-width: 0;
  flex: 1;
}
.sw-name {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-weight: 600;
  font-size: 13px;
}
.sw-ver {
  font-size: 11.5px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.sw-acts {
  display: flex;
  gap: 4px;
  border-top: 1px dashed var(--ws-border);
  padding-top: 6px;
}
.sw-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  padding: 18px 0;
}
.sw-empty-text {
  font-size: 12.5px;
}

/* 快捷入口 */
.quick-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
}
.quick-item {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 9px 10px;
  border: 1px solid var(--ws-border);
  border-radius: 7px;
  background: var(--ws-bg-soft);
  cursor: pointer;
  text-align: left;
  color: var(--ws-text);
  font: inherit;
  transition: border-color 0.15s, transform 0.12s;
  min-width: 0;
}
.quick-item:hover {
  border-color: var(--ws-primary);
  transform: translateY(-1px);
}
.quick-icon {
  width: 30px;
  height: 30px;
  border-radius: 7px;
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
}
.quick-text {
  min-width: 0;
}
.quick-label {
  font-size: 12.5px;
  font-weight: 600;
  white-space: nowrap;
}
.quick-desc {
  font-size: 11px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

/* 备忘录 */
.memo-title {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}
.memo-saved {
  font-size: 11.5px;
}
.memo-area {
  width: 100%;
  resize: vertical;
  min-height: 70px;
  border: 1px solid var(--ws-border);
  border-radius: 7px;
  background: var(--ws-bg-soft);
  color: var(--ws-text);
  padding: 8px 10px;
  font: inherit;
  font-size: 12.5px;
  line-height: 1.5;
  outline: none;
  transition: border-color 0.15s;
}
.memo-area:focus {
  border-color: var(--ws-primary);
}

@media (max-width: 1200px) {
  .overview-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
  .main-grid {
    grid-template-columns: 1fr;
  }
}
@media (max-width: 680px) {
  .overview-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .kpi-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .quick-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .sys-kernel {
    display: none;
  }
}
</style>

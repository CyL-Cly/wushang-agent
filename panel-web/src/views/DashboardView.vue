<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { NAlert, NButton, NIcon, NProgress, NTag, useMessage } from 'naive-ui'
import {
  ArrowDown,
  ArrowUp,
  Clock,
  Copy,
  Cpu,
  HardDrive,
  MemoryStick,
  MonitorSmartphone,
  Network,
  RefreshCw,
  Server,
  Settings2,
  SquareTerminal,
  ListTodo,
  Globe,
} from 'lucide-vue-next'
import { api, type OverviewData } from '../api'
import { apiUrl, errorMessage, formatBytes, formatDuration, formatRate, formatTime } from '../api/client'
import { useThemeStore } from '../stores/theme'
import TrendChart, { type TrendSeries } from '../components/TrendChart.vue'

const router = useRouter()
const theme = useThemeStore()
const message = useMessage()

const data = ref<OverviewData | null>(null)
const loading = ref(false)
const error = ref('')
const updatedAt = ref(0)
let timer: number | null = null
let busy = false

async function refresh(manual = false) {
  if (busy) return
  busy = true
  if (manual) loading.value = true
  try {
    const r = await api.overview()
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

function tick() {
  if (document.hidden) return
  void refresh()
}

function onVisibility() {
  if (!document.hidden) void refresh()
}

function onManualRefresh() {
  void refresh(true)
}

onMounted(() => {
  void refresh(true)
  timer = window.setInterval(tick, 3000)
  document.addEventListener('visibilitychange', onVisibility)
  window.addEventListener('ws:refresh', onManualRefresh)
})

onBeforeUnmount(() => {
  if (timer !== null) window.clearInterval(timer)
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
function progressColor(p: number): string {
  if (p >= 90) return '#ef4444'
  if (p >= 75) return '#f59e0b'
  return '#2563eb'
}

const cpuSeries = computed<TrendSeries[]>(() => [
  { name: 'CPU', data: chart.value.cpu || [], color: '#2563eb' },
  { name: '内存', data: chart.value.mem || [], color: '#8b5cf6' },
])
const netSeries = computed<TrendSeries[]>(() => [
  { name: '上行', data: chart.value.net_out || [], color: '#16a34a' },
  { name: '下行', data: chart.value.net_in || [], color: '#2563eb' },
])

const loadAvg = computed(() => {
  const l = cpu.value?.load || []
  return [0, 1, 2].map((i) => fixed(l[i], 2)).join(' / ')
})

const memUsedPct = computed(() => pct(mem.value?.percent))
const swapPct = computed(() => (mem.value?.swap_total ? pct((Number(mem.value.swap_used) * 100) / Number(mem.value.swap_total)) : 0))

async function copyAddress() {
  const url = window.location.origin + apiUrl('/')
  try {
    await navigator.clipboard.writeText(url)
    message.success('面板地址已复制')
  } catch {
    message.info(url)
  }
}

const quickActions = [
  { key: 'terminal', label: '打开终端', desc: '本机 Shell 终端', icon: SquareTerminal, run: () => router.push('/terminal') },
  { key: 'tasks', label: '后台任务', desc: '查看任务进度与日志', icon: ListTodo, run: () => router.push('/tasks') },
  { key: 'refresh', label: '刷新数据', desc: '立即拉取最新监控数据', icon: RefreshCw, run: () => refresh(true) },
  { key: 'copy', label: '复制面板地址', desc: '复制当前随机入口地址', icon: Copy, run: copyAddress },
]
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">首页</h1>
        <div class="ws-muted dash-sub">
          {{ updatedAt ? '最近更新 ' + formatTime(updatedAt / 1000) + ' · 每 3 秒自动刷新' : '正在加载服务器状态…' }}
        </div>
      </div>
      <n-button secondary :loading="loading" @click="refresh(true)">
        <template #icon><n-icon :component="RefreshCw" /></template>刷新
      </n-button>
    </div>

    <n-alert v-if="error" type="warning" :show-icon="true" class="dash-alert" closable @close="error = ''">
      {{ error }}
    </n-alert>

    <!-- 主机信息 -->
    <section class="ws-card host-card">
      <div class="host-main">
        <div class="host-avatar">
          <n-icon :component="Server" :size="24" />
        </div>
        <div class="host-info">
          <div class="host-name">{{ host?.hostname || '-' }}</div>
          <div class="host-tags">
            <n-tag size="small" :bordered="false" type="info">{{ host?.os || '未知系统' }}</n-tag>
            <n-tag size="small" :bordered="false">内核 {{ host?.kernel || '-' }}</n-tag>
            <n-tag size="small" :bordered="false">{{ host?.arch || '-' }}</n-tag>
            <n-tag v-if="host?.cpu_model" size="small" :bordered="false" :title="host.cpu_model">{{ host.cores }} 核 · {{ host.cpu_model }}</n-tag>
          </div>
        </div>
      </div>
      <div class="host-stats">
        <div class="host-stat">
          <div class="ws-muted host-stat-label"><n-icon :component="MonitorSmartphone" :size="14" /> 内网 IP</div>
          <div class="host-stat-val ws-mono" :title="(host?.ips || []).join(', ')">
            {{ host?.ips && host.ips.length ? host.ips.join(', ') : '-' }}
          </div>
        </div>
        <div class="host-stat">
          <div class="ws-muted host-stat-label"><n-icon :component="Clock" :size="14" /> 运行时间</div>
          <div class="host-stat-val">{{ formatDuration(host?.uptime) }}</div>
        </div>
        <div class="host-stat">
          <div class="ws-muted host-stat-label"><n-icon :component="Globe" :size="14" /> 网站</div>
          <div class="host-stat-val">
            <template v-if="counts.sites">共 {{ counts.sites }} 个，运行中 {{ counts.sites_enabled }} 个</template>
            <template v-else>尚未创建网站</template>
          </div>
        </div>
      </div>
    </section>

    <!-- 资源卡片 -->
    <div class="metric-grid">
      <section class="ws-card metric-card">
        <div class="metric-head">
          <div class="metric-title"><n-icon :component="Cpu" :size="16" /> CPU</div>
          <span class="metric-big">{{ fixed(cpu?.usage) }}<small>%</small></span>
        </div>
        <n-progress type="line" :percentage="pct(cpu?.usage)" :color="progressColor(pct(cpu?.usage))" :height="8" :show-indicator="false" />
        <div class="metric-rows">
          <div><span class="ws-muted">核心数</span><span>{{ cpu?.cores ?? host?.cores ?? '-' }} 核</span></div>
          <div><span class="ws-muted">负载 (1/5/15 分钟)</span><span>{{ loadAvg }}</span></div>
          <div><span class="ws-muted">进程数</span><span>{{ cpu?.processes ?? '-' }}</span></div>
        </div>
      </section>

      <section class="ws-card metric-card">
        <div class="metric-head">
          <div class="metric-title"><n-icon :component="MemoryStick" :size="16" /> 内存</div>
          <span class="metric-big">{{ fixed(mem?.percent) }}<small>%</small></span>
        </div>
        <n-progress type="line" :percentage="memUsedPct" :color="progressColor(memUsedPct)" :height="8" :show-indicator="false" />
        <div class="metric-rows">
          <div><span class="ws-muted">已用 / 总量</span><span>{{ formatBytes(mem?.used) }} / {{ formatBytes(mem?.total) }}</span></div>
          <div><span class="ws-muted">可用 / 缓存</span><span>{{ formatBytes(mem?.available) }} / {{ formatBytes(mem?.cached) }}</span></div>
          <div>
            <span class="ws-muted">Swap</span>
            <span v-if="mem?.swap_total">{{ formatBytes(mem.swap_used) }} / {{ formatBytes(mem.swap_total) }} ({{ fixed(swapPct) }}%)</span>
            <span v-else>未启用</span>
          </div>
        </div>
      </section>

      <section class="ws-card metric-card">
        <div class="metric-head">
          <div class="metric-title"><n-icon :component="Network" :size="16" /> 网络</div>
          <div class="net-speeds">
            <span class="up"><n-icon :component="ArrowUp" :size="13" />{{ formatRate(net?.up) }}</span>
            <span class="down"><n-icon :component="ArrowDown" :size="13" />{{ formatRate(net?.down) }}</span>
          </div>
        </div>
        <div class="metric-rows">
          <div><span class="ws-muted">累计上传</span><span>{{ formatBytes(net?.total_up) }}</span></div>
          <div><span class="ws-muted">累计下载</span><span>{{ formatBytes(net?.total_down) }}</span></div>
        </div>
        <div class="iface-list">
          <div v-for="i in net?.interfaces || []" :key="i.name" class="iface-row">
            <span class="ws-mono iface-name">{{ i.name }}</span>
            <span class="up">↑ {{ formatRate(i.tx_speed) }}</span>
            <span class="down">↓ {{ formatRate(i.rx_speed) }}</span>
          </div>
          <div v-if="!(net?.interfaces || []).length" class="ws-muted iface-empty">暂无网卡数据</div>
        </div>
      </section>

      <section class="ws-card metric-card">
        <div class="metric-head">
          <div class="metric-title"><n-icon :component="Settings2" :size="16" /> 磁盘 IO</div>
        </div>
        <div class="io-grid">
          <div class="io-item">
            <div class="ws-muted">读取</div>
            <div class="io-val">{{ formatRate(io?.read) }}</div>
            <div class="ws-muted io-total">累计 {{ formatBytes(io?.read_total) }}</div>
          </div>
          <div class="io-item">
            <div class="ws-muted">写入</div>
            <div class="io-val">{{ formatRate(io?.write) }}</div>
            <div class="ws-muted io-total">累计 {{ formatBytes(io?.write_total) }}</div>
          </div>
        </div>
      </section>
    </div>

    <!-- 磁盘分区 -->
    <section class="ws-card panel-block">
      <div class="block-head">
        <div class="metric-title"><n-icon :component="HardDrive" :size="16" /> 磁盘分区</div>
        <span class="ws-muted block-sub">{{ disks.length }} 个挂载点</span>
      </div>
      <div v-if="disks.length === 0" class="ws-muted block-empty">暂无磁盘信息</div>
      <div class="disk-grid">
        <div v-for="d in disks" :key="d.mount" class="disk-item">
          <div class="disk-top">
            <span class="ws-mono disk-mount" :title="d.device + ' (' + (d.fs || '') + ')'">{{ d.mount }}</span>
            <span class="disk-pct" :style="{ color: progressColor(pct(d.percent)) }">{{ fixed(d.percent) }}%</span>
          </div>
          <n-progress type="line" :percentage="pct(d.percent)" :color="progressColor(pct(d.percent))" :height="8" :show-indicator="false" />
          <div class="disk-sub ws-muted">
            <span>{{ formatBytes(d.used) }} / {{ formatBytes(d.total) }}</span>
            <span>可用 {{ formatBytes(d.avail) }}</span>
          </div>
        </div>
      </div>
    </section>

    <!-- 趋势图 -->
    <div class="chart-grid">
      <section class="ws-card panel-block">
        <div class="block-head">
          <div class="metric-title">CPU / 内存使用率</div>
          <span class="ws-muted block-sub">最近 60 个采样点</span>
        </div>
        <TrendChart :series="cpuSeries" :times="chart.t" mode="percent" :dark="theme.isDark" :height="220" />
      </section>
      <section class="ws-card panel-block">
        <div class="block-head">
          <div class="metric-title">网络实时速率</div>
          <span class="ws-muted block-sub">最近 60 个采样点</span>
        </div>
        <TrendChart :series="netSeries" :times="chart.t" mode="rate" :dark="theme.isDark" :height="220" />
      </section>
    </div>

    <!-- 快捷操作 -->
    <section class="ws-card panel-block">
      <div class="block-head">
        <div class="metric-title">快捷操作</div>
      </div>
      <div class="quick-grid">
        <button v-for="a in quickActions" :key="a.key" class="quick-item" @click="a.run">
          <div class="quick-icon"><n-icon :component="a.icon" :size="20" /></div>
          <div class="quick-text">
            <div class="quick-label">{{ a.label }}</div>
            <div class="ws-muted quick-desc">{{ a.desc }}</div>
          </div>
        </button>
      </div>
    </section>
  </div>
</template>

<style scoped>
.dash-sub {
  font-size: 12px;
  margin-top: 4px;
}
.dash-alert {
  margin-bottom: 14px;
}
.host-card {
  padding: 16px 18px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 18px;
  flex-wrap: wrap;
  margin-bottom: 16px;
}
.host-main {
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 0;
}
.host-avatar {
  width: 46px;
  height: 46px;
  border-radius: 12px;
  background: linear-gradient(135deg, #2563eb, #0ea5e9);
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
}
.host-name {
  font-size: 18px;
  font-weight: 600;
  line-height: 1.3;
}
.host-tags {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 6px;
}
.host-stats {
  display: flex;
  gap: 26px;
  flex-wrap: wrap;
}
.host-stat-label {
  display: flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
}
.host-stat-val {
  font-size: 14px;
  margin-top: 2px;
  max-width: 340px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.metric-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 16px;
  margin-bottom: 16px;
}
.metric-card {
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}
.metric-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.metric-title {
  display: flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
}
.metric-big {
  font-size: 26px;
  font-weight: 700;
  line-height: 1;
  font-variant-numeric: tabular-nums;
}
.metric-big small {
  font-size: 13px;
  font-weight: 500;
  margin-left: 1px;
  color: var(--ws-text-2);
}
.metric-rows {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 13px;
}
.metric-rows > div {
  display: flex;
  justify-content: space-between;
  gap: 10px;
}
.metric-rows > div > span:last-child {
  text-align: right;
  word-break: break-all;
  font-variant-numeric: tabular-nums;
}
.net-speeds {
  display: flex;
  gap: 12px;
  font-size: 13px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.net-speeds span {
  display: inline-flex;
  align-items: center;
  gap: 2px;
}
.up {
  color: var(--ws-up);
}
.down {
  color: var(--ws-down);
}
.iface-list {
  border-top: 1px dashed var(--ws-border);
  padding-top: 8px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 12px;
  max-height: 96px;
  overflow-y: auto;
}
.iface-row {
  display: flex;
  gap: 10px;
  align-items: center;
}
.iface-name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.iface-empty {
  text-align: center;
  padding: 6px 0;
}
.io-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}
.io-item {
  background: var(--ws-bg-soft);
  border-radius: 8px;
  padding: 12px;
  font-size: 12px;
}
.io-val {
  font-size: 18px;
  font-weight: 600;
  margin: 2px 0;
  font-variant-numeric: tabular-nums;
}
.io-total {
  font-size: 11px;
}
.panel-block {
  padding: 16px;
  margin-bottom: 16px;
}
.block-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 12px;
}
.block-sub {
  font-size: 12px;
}
.block-empty {
  text-align: center;
  padding: 18px 0;
}
.disk-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 16px;
}
.disk-item {
  min-width: 0;
}
.disk-top {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 6px;
}
.disk-mount {
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.disk-pct {
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.disk-sub {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  margin-top: 5px;
  flex-wrap: wrap;
}
.chart-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(380px, 1fr));
  gap: 16px;
  margin-bottom: 16px;
}
.chart-grid .panel-block {
  margin-bottom: 0;
}
.quick-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
}
.quick-item {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px 14px;
  border: 1px solid var(--ws-border);
  border-radius: 8px;
  background: var(--ws-bg-soft);
  cursor: pointer;
  text-align: left;
  color: var(--ws-text);
  font: inherit;
  transition: border-color 0.15s, transform 0.15s;
}
.quick-item:hover {
  border-color: #2563eb;
  transform: translateY(-1px);
}
.quick-icon {
  width: 38px;
  height: 38px;
  border-radius: 10px;
  background: rgba(37, 99, 235, 0.12);
  color: #2563eb;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
}
.quick-label {
  font-weight: 500;
}
.quick-desc {
  font-size: 12px;
}
@media (max-width: 520px) {
  .chart-grid {
    grid-template-columns: 1fr;
  }
  .host-stats {
    gap: 12px;
    width: 100%;
  }
  .host-stat-val {
    max-width: 100%;
  }
}
</style>
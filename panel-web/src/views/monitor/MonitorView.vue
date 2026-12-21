<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NInput,
  NPopconfirm,
  NRadioButton,
  NRadioGroup,
  NSpace,
  NSwitch,
  NTabPane,
  NTabs,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Skull, Zap } from 'lucide-vue-next'
import { monitorApi } from '../../api/modules'
import { errorMessage, formatBytes, formatRate } from '../../api/client'
import { useAuthStore } from '../../stores/auth'
import { useThemeStore } from '../../stores/theme'
import TrendChart, { type TrendSeries } from '../../components/TrendChart.vue'

const auth = useAuthStore()
const message = useMessage()
const theme = useThemeStore()
type Row = Record<string, any>

const minutes = ref(60)
const rows = ref<Row[]>([])
const processes = ref<Row[]>([])
const network = ref<Row | null>(null)
const keyword = ref('')
const loading = ref(false)
const autoRefresh = ref(false)
let timer: number | null = null

const rangeOptions = [
  { label: '1 小时', value: 60 },
  { label: '24 小时', value: 1440 },
  { label: '7 天', value: 10080 },
  { label: '30 天', value: 43200 },
]

async function loadHistory() {
  loading.value = true
  try {
    rows.value = await monitorApi.history({ minutes: minutes.value })
  } catch (e) {
    message.error('读取历史失败：' + errorMessage(e))
  } finally {
    loading.value = false
  }
}

async function loadProcesses() {
  if (!auth.isAdmin) return
  try {
    const r = await monitorApi.processes()
    processes.value = r.items
  } catch (e) {
    message.error('读取进程失败：' + errorMessage(e))
  }
}

async function loadNetwork() {
  try {
    network.value = await monitorApi.network()
  } catch (e) {
    message.error('读取网络失败：' + errorMessage(e))
  }
}

async function refreshAll() {
  await Promise.all([loadHistory(), loadProcesses(), loadNetwork()])
}

function stopTimer() {
  if (timer !== null) {
    window.clearInterval(timer)
    timer = null
  }
}

watch(autoRefresh, (on) => {
  stopTimer()
  if (on) {
    timer = window.setInterval(() => {
      if (!document.hidden) void refreshAll()
    }, 10000)
  }
})

const times = computed(() => rows.value.map((r) => Number(r.t)))
const cpuSeries = computed<TrendSeries[]>(() => [
  { name: 'CPU', data: rows.value.map((r) => Number(r.cpu || 0)), color: theme.primary },
  { name: '负载', data: rows.value.map((r) => Number(r.load || 0)), color: '#f59e0b' },
])
const memSeries = computed<TrendSeries[]>(() => [
  { name: '内存占用', data: rows.value.map((r) => Number(r.mem || 0)), color: '#8b5cf6' },
])
const netSeries = computed<TrendSeries[]>(() => [
  { name: '上行', data: rows.value.map((r) => Number(r.net_out || 0)), color: '#f97316' },
  { name: '下行', data: rows.value.map((r) => Number(r.net_in || 0)), color: '#2563eb' },
])
const ioSeries = computed<TrendSeries[]>(() => [
  { name: '读取', data: rows.value.map((r) => Number(r.io_read || 0)), color: '#0ea5e9' },
  { name: '写入', data: rows.value.map((r) => Number(r.io_write || 0)), color: '#f97316' },
])

const filtered = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  if (!kw) return processes.value
  return processes.value.filter(
    (p) =>
      String(p.name || '').toLowerCase().includes(kw) ||
      String(p.cmd || '').toLowerCase().includes(kw) ||
      String(p.user || '').toLowerCase().includes(kw) ||
      String(p.pid).includes(kw),
  )
})

async function kill(pid: number, signal = 15) {
  try {
    await monitorApi.kill(pid, signal)
    message.success(`已向进程 ${pid} 发送 ${signal === 9 ? 'SIGKILL' : 'SIGTERM'}`)
    await loadProcesses()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

const procColumns = computed<DataTableColumns<Row>>(() => [
  { title: 'PID', key: 'pid', width: 85, sorter: (a, b) => Number(a.pid || 0) - Number(b.pid || 0) },
  { title: '名称', key: 'name', minWidth: 160, sorter: (a, b) => String(a.name || '').localeCompare(String(b.name || '')) },
  { title: '用户', key: 'user', width: 100 },
  {
    title: 'CPU %',
    key: 'cpu',
    width: 95,
    defaultSortOrder: 'descend',
    sorter: (a, b) => Number(a.cpu || 0) - Number(b.cpu || 0),
    render: (r) => h('span', { class: 'ws-num' }, Number(r.cpu || 0).toFixed(1)),
  },
  {
    title: '内存',
    key: 'mem',
    width: 110,
    sorter: (a, b) => Number(a.mem || 0) - Number(b.mem || 0),
    render: (r) => h('span', { class: 'ws-num' }, formatBytes(r.mem)),
  },
  { title: '线程', key: 'threads', width: 72 },
  { title: '状态', key: 'status', width: 78 },
  { title: '路径', key: 'path', minWidth: 220, render: (r) => h('span', { class: 'ws-mono' }, r.path || '-') },
  {
    title: '操作',
    key: 'actions',
    width: 170,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(
            NPopconfirm,
            { onPositiveClick: () => kill(row.pid, 15) },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'warning' }, { icon: () => h(Skull, { size: 13 }), default: () => '结束' }),
              default: () => `向进程 ${row.pid}（${row.name}）发送 SIGTERM？`,
            },
          ),
          h(
            NPopconfirm,
            { onPositiveClick: () => kill(row.pid, 9) },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Zap, { size: 13 }), default: () => '强制' }),
              default: () => `向进程 ${row.pid}（${row.name}）发送 SIGKILL 强制结束？`,
            },
          ),
        ],
      }),
  },
])

const ifaceColumns = computed<DataTableColumns<Row>>(() => [
  { title: '网卡', key: 'name', minWidth: 140 },
  { title: '下行速率', key: 'rx_speed', width: 140, render: (r) => formatRate(r.rx_speed) },
  { title: '上行速率', key: 'tx_speed', width: 140, render: (r) => formatRate(r.tx_speed) },
  { title: '累计接收', key: 'rx', minWidth: 140, render: (r) => formatBytes(r.rx) },
  { title: '累计发送', key: 'tx', minWidth: 140, render: (r) => formatBytes(r.tx) },
])

onMounted(async () => {
  window.addEventListener('ws:refresh', refreshAll)
  await refreshAll()
})

onBeforeUnmount(() => {
  stopTimer()
  window.removeEventListener('ws:refresh', refreshAll)
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">监控</h1>
        <div class="ws-muted head-sub">查看历史趋势、进程与网络详情。可前往<router-link class="ws-link" to="/services">系统服务</router-link>管理进程，或查看<router-link class="ws-link" to="/logs">日志</router-link>。</div>
      </div>
      <n-space align="center" :size="10">
        <n-radio-group v-model:value="minutes" size="small" @update:value="loadHistory">
          <n-radio-button v-for="opt in rangeOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</n-radio-button>
        </n-radio-group>
        <div class="auto-wrap">
          <span class="ws-muted" style="font-size: 12px">自动刷新 (10s)</span>
          <n-switch v-model:value="autoRefresh" size="small" />
        </div>
        <n-button size="small" secondary :loading="loading" @click="refreshAll">
          <template #icon><RefreshCw :size="14" /></template>
          刷新
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="!rows.length && !loading" type="info" :show-icon="true" style="margin-bottom: 12px">
      所选时间范围内暂无采样数据。
    </n-alert>

    <div class="chart-grid">
      <n-card :bordered="true" title="CPU 与负载" size="small">
        <TrendChart :series="cpuSeries" :times="times" mode="percent" :height="220" :dark="theme.isDark" />
      </n-card>
      <n-card :bordered="true" title="内存占用" size="small">
        <TrendChart :series="memSeries" :times="times" mode="bytes" :height="220" :dark="theme.isDark" />
      </n-card>
      <n-card :bordered="true" title="网络速率" size="small">
        <TrendChart :series="netSeries" :times="times" mode="rate" :height="220" :dark="theme.isDark" />
      </n-card>
      <n-card :bordered="true" title="磁盘 IO" size="small">
        <TrendChart :series="ioSeries" :times="times" mode="rate" :height="220" :dark="theme.isDark" />
      </n-card>
    </div>

    <n-card :bordered="true" content-style="padding: 12px" style="margin-top: 12px">
      <n-tabs type="line">
        <n-tab-pane v-if="auth.isAdmin" name="procs" tab="进程">
          <div class="ws-filter-bar">
            <n-space align="center">
              <n-input v-model:value="keyword" size="small" placeholder="搜索进程名、命令、用户或 PID" clearable style="width: 280px" />
              <n-tag size="small" :bordered="false">共 {{ filtered.length }} / {{ processes.length }} 个进程</n-tag>
            </n-space>
            <n-button size="small" secondary @click="loadProcesses">刷新进程</n-button>
          </div>
          <n-data-table :columns="procColumns" :data="filtered" :row-key="(r: Row) => r.pid" size="small" />
        </n-tab-pane>
        <n-tab-pane name="net" tab="网络">
          <n-button size="small" secondary style="margin-bottom: 10px" @click="loadNetwork">刷新</n-button>
          <div v-if="network" class="ws-muted net-sum">
            当前下行 {{ formatRate(network.down) }} · 上行 {{ formatRate(network.up) }} · 累计接收 {{ formatBytes(network.total_down) }} · 累计发送 {{ formatBytes(network.total_up) }}
          </div>
          <n-data-table :columns="ifaceColumns" :data="network?.interfaces || []" :row-key="(r: Row) => r.name" size="small" />
        </n-tab-pane>
      </n-tabs>
    </n-card>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 12.5px;
  margin-top: 3px;
}
.auto-wrap {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.chart-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
  gap: 12px;
}
.net-sum {
  font-size: 13px;
  margin-bottom: 10px;
}
@media (max-width: 520px) {
  .chart-grid {
    grid-template-columns: 1fr;
  }
}
</style>

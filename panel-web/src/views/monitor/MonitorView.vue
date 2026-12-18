<script setup lang="ts">
import { computed, h, onMounted, ref } from 'vue'
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NInput,
  NPopconfirm,
  NSelect,
  NSpace,
  NTabPane,
  NTabs,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Skull } from 'lucide-vue-next'
import { monitorApi } from '../../api/modules'
import { errorMessage, formatBytes, formatRate } from '../../api/client'
import { useThemeStore } from '../../stores/theme'
import TrendChart, { type TrendSeries } from '../../components/TrendChart.vue'

const message = useMessage()
const theme = useThemeStore()
type Row = Record<string, any>

const minutes = ref(60)
const rows = ref<Row[]>([])
const processes = ref<Row[]>([])
const network = ref<Row | null>(null)
const keyword = ref('')
const loading = ref(false)

const rangeOptions = [
  { label: '最近 1 小时', value: 60 },
  { label: '最近 24 小时', value: 1440 },
  { label: '最近 7 天', value: 10080 },
  { label: '最近 30 天', value: 43200 },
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

const times = computed(() => rows.value.map((r) => Number(r.t)))
const cpuSeries = computed<TrendSeries[]>(() => [
  { name: 'CPU', data: rows.value.map((r) => Number(r.cpu || 0)), color: '#2563eb' },
  { name: '负载', data: rows.value.map((r) => Number(r.load || 0)), color: '#f59e0b' },
])
const memSeries = computed<TrendSeries[]>(() => [
  { name: '内存占用', data: rows.value.map((r) => Number(r.mem || 0)), color: '#8b5cf6' },
])
const netSeries = computed<TrendSeries[]>(() => [
  { name: '上行', data: rows.value.map((r) => Number(r.net_out || 0)), color: '#16a34a' },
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
    message.success(`已向进程 ${pid} 发送信号`)
    await loadProcesses()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

const procColumns = computed<DataTableColumns<Row>>(() => [
  { title: 'PID', key: 'pid', width: 90 },
  { title: '名称', key: 'name', minWidth: 160 },
  { title: '用户', key: 'user', width: 110 },
  { title: 'CPU %', key: 'cpu', width: 100, render: (r) => Number(r.cpu || 0).toFixed(1) },
  { title: '内存', key: 'mem', width: 110, render: (r) => formatBytes(r.mem) },
  { title: '线程', key: 'threads', width: 80 },
  { title: '状态', key: 'status', width: 80 },
  { title: '路径', key: 'path', minWidth: 220, render: (r) => h('span', { class: 'ws-mono' }, r.path || '-') },
  {
    title: '操作',
    key: 'actions',
    width: 130,
    render: (row) =>
      h(
        NPopconfirm,
        { onPositiveClick: () => kill(row.pid) },
        {
          trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Skull, { size: 13 }), default: () => '结束' }),
          default: () => `向进程 ${row.pid}（${row.name}）发送 SIGTERM？`,
        },
      ),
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
  await Promise.all([loadHistory(), loadProcesses(), loadNetwork()])
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">监控</h1>
        <div class="ws-muted head-sub">历史趋势、进程与网络详情；历史数据按面板设置保留。</div>
      </div>
      <n-space>
        <n-select v-model:value="minutes" :options="rangeOptions" style="width: 160px" @update:value="loadHistory" />
        <n-button secondary @click="loadHistory">
          <template #icon><RefreshCw :size="15" /></template>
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
        <TrendChart :series="memSeries" :times="times" mode="rate" :height="220" :dark="theme.isDark" />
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
        <n-tab-pane name="procs" tab="进程">
          <n-space style="margin-bottom: 10px">
            <n-input v-model:value="keyword" placeholder="搜索进程名、命令、用户或 PID" clearable style="width: 300px" />
            <n-button size="small" secondary @click="loadProcesses">刷新</n-button>
          </n-space>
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
  font-size: 13px;
  margin-top: 4px;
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
</style>

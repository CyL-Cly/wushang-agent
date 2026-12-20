<script setup lang="ts">
import { computed, h, onMounted, ref } from 'vue'
import {
  NButton,
  NCard,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NInput,
  NSpace,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, FileText } from 'lucide-vue-next'
import { serviceApi } from '../../api/modules'
import { errorMessage } from '../../api/client'

const message = useMessage()
type Row = Record<string, any>

const rows = ref<Row[]>([])
const keyword = ref('')
const loading = ref(false)
const logs = ref('')
const logsUnit = ref('')
const logsOpen = ref(false)

async function load() {
  loading.value = true
  try {
    rows.value = await serviceApi.list()
  } catch (e) {
    message.error('读取服务失败：' + errorMessage(e))
  } finally {
    loading.value = false
  }
}

const filtered = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  if (!kw) return rows.value
  return rows.value.filter(
    (r) => String(r.unit).toLowerCase().includes(kw) || String(r.description || '').toLowerCase().includes(kw),
  )
})

async function act(unit: string, action: string) {
  try {
    const r = await serviceApi.action(unit, action)
    message.success(r.output ? String(r.output).slice(0, 80) : `${unit} ${action} 完成`)
    await load()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

async function showLogs(unit: string) {
  logsUnit.value = unit
  logsOpen.value = true
  logs.value = ''
  try {
    const r = await serviceApi.logs(unit)
    logs.value = r.output || '（无日志）'
  } catch (e) {
    logs.value = '读取日志失败：' + errorMessage(e)
  }
}

const columns = computed<DataTableColumns<Row>>(() => [
  { title: '服务单元', key: 'unit', minWidth: 200, render: (r) => h('span', { class: 'ws-mono' }, r.unit) },
  { title: '描述', key: 'description', minWidth: 220, render: (r) => r.description || '-' },
  {
    title: '运行状态',
    key: 'active',
    width: 130,
    render: (r) =>
      h(
        NTag,
        {
          size: 'small',
          bordered: false,
          type: r.active === 'active' ? 'success' : r.active === 'failed' ? 'error' : 'warning',
        },
        { default: () => `${r.active}${r.sub ? ' · ' + r.sub : ''}` },
      ),
  },
  { title: '开机自启', key: 'enabled', width: 120, render: (r) => r.enabled || '-' },
  {
    title: '操作',
    key: 'actions',
    width: 300,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => act(row.unit, 'start') }, { default: () => '启动' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => act(row.unit, 'stop') }, { default: () => '停止' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => act(row.unit, 'restart') }, { default: () => '重启' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => act(row.unit, 'reload') }, { default: () => '重载' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => act(row.unit, row.enabled === 'enabled' ? 'disable' : 'enable') }, {
            default: () => (row.enabled === 'enabled' ? '取消自启' : '开机自启'),
          }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => showLogs(row.unit) }, { icon: () => h(FileText, { size: 13 }), default: () => '日志' }),
        ],
      }),
  },
])

onMounted(load)
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">系统服务</h1>
        <div class="ws-muted head-sub">这里的操作直接影响本机 systemd 服务。可到<router-link class="ws-link" to="/software">软件商店</router-link>安装软件，或在<router-link class="ws-link" to="/monitor">监控</router-link>查看进程。</div>
      </div>
      <n-button secondary :loading="loading" @click="load">
        <template #icon><RefreshCw :size="15" /></template>
        刷新
      </n-button>
    </div>

    <n-card :bordered="true" content-style="padding: 12px">
      <n-space style="margin-bottom: 10px">
        <n-input v-model:value="keyword" placeholder="搜索服务名或描述" clearable style="width: 280px" />
      </n-space>
      <n-data-table :columns="columns" :data="filtered" :row-key="(r: Row) => r.unit" size="small" />
    </n-card>

    <n-drawer v-model:show="logsOpen" :width="640" placement="right">
      <n-drawer-content :title="`${logsUnit} 日志`" closable>
        <n-button size="small" secondary style="margin-bottom: 8px" @click="showLogs(logsUnit)">刷新</n-button>
        <pre class="svc-logs">{{ logs }}</pre>
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.svc-logs {
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  padding: 10px;
  font-size: 12px;
  max-height: 76vh;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>

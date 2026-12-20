<script setup lang="ts">
import { computed, h, onMounted, ref } from 'vue'
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NPopconfirm,
  NSpace,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Download, Trash2, Archive, RotateCcw } from 'lucide-vue-next'
import { backupApi } from '../../api/modules'
import { errorMessage, formatBytes, formatTime } from '../../api/client'

const message = useMessage()
type Row = Record<string, any>

const rows = ref<Row[]>([])
const loading = ref(false)
const creating = ref(false)

async function load() {
  loading.value = true
  try {
    rows.value = await backupApi.list()
  } catch (e) {
    message.error('读取备份失败：' + errorMessage(e))
  } finally {
    loading.value = false
  }
}

async function create() {
  creating.value = true
  try {
    const r = await backupApi.create()
    message.success(`备份完成：${r.name}`)
    await load()
  } catch (e) {
    message.error('备份失败：' + errorMessage(e))
  } finally {
    creating.value = false
  }
}

function download(name: string) {
  window.open(backupApi.downloadUrl(name), '_blank')
}

async function remove(name: string) {
  try {
    await backupApi.remove(name)
    message.success('已删除')
    await load()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

async function restore(name: string) {
  try {
    await backupApi.restore(name)
    message.warning('恢复已提交，面板将自动重启')
  } catch (e) {
    message.error('恢复失败：' + errorMessage(e))
  }
}

const columns = computed<DataTableColumns<Row>>(() => [
  { title: '备份文件', key: 'name', minWidth: 260, render: (r) => h('span', { class: 'ws-mono' }, r.name) },
  { title: '大小', key: 'size', width: 120, render: (r) => formatBytes(r.size) },
  { title: '创建时间', key: 'mtime', width: 180, render: (r) => formatTime(r.mtime) },
  {
    title: '操作',
    key: 'actions',
    width: 280,
    render: (row) =>
      h(NSpace, { size: 6 }, {
        default: () => [
          h(NButton, { size: 'tiny', secondary: true, onClick: () => download(row.name) }, { icon: () => h(Download, { size: 13 }), default: () => '下载' }),
          h(
            NPopconfirm,
            { onPositiveClick: () => restore(row.name) },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'warning' }, { icon: () => h(RotateCcw, { size: 13 }), default: () => '恢复' }),
              default: () => `恢复 ${row.name}？当前数据会被覆盖，面板将自动重启。`,
            },
          ),
          h(
            NPopconfirm,
            { onPositiveClick: () => remove(row.name) },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
              default: () => `删除备份 ${row.name}？`,
            },
          ),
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
        <h1 class="ws-page-title">备份恢复</h1>
        <div class="ws-muted head-sub">备份<router-link class="ws-link" to="/settings">面板配置</router-link>与数据库。恢复前建议先创建一次新的备份。</div>
      </div>
      <n-space>
        <n-button secondary :loading="loading" @click="load">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button type="primary" :loading="creating" @click="create">
          <template #icon><Archive :size="15" /></template>
          立即备份
        </n-button>
      </n-space>
    </div>

    <n-alert type="warning" :show-icon="true" style="margin-bottom: 12px">
      当前版本备份内容为面板数据库与配置。恢复会覆盖现有数据并重启面板，请确认已了解影响。
    </n-alert>

    <n-card :bordered="true" content-style="padding: 0">
      <n-data-table :columns="columns" :data="rows" :row-key="(r: Row) => r.name" size="small" />
    </n-card>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
</style>

<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from 'vue'
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NForm,
  NFormItem,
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
import { RefreshCw, Plus, Play, FileText, Trash2, Pencil } from 'lucide-vue-next'
import { cronApi, type CronJob } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'
import { useTaskStore } from '../../stores/tasks'

const message = useMessage()
const tasks = useTaskStore()
const jobs = useAsync(() => cronApi.list())

const PRESETS = [
  { label: '每分钟', value: '* * * * *' },
  { label: '每小时整点', value: '0 * * * *' },
  { label: '每天 03:00', value: '0 3 * * *' },
  { label: '每周一 03:00', value: '0 3 * * 1' },
  { label: '每月 1 日 03:00', value: '0 3 1 * *' },
]

const editor = reactive({ show: false, saving: false, editing: null as CronJob | null, name: '', expr: '0 3 * * *', command: '', remark: '', enabled: true })
const logs = reactive({ show: false, job: null as CronJob | null, lines: [] as string[], loading: false })

function openAdd() {
  editor.editing = null
  editor.name = ''
  editor.expr = '0 3 * * *'
  editor.command = ''
  editor.remark = ''
  editor.enabled = true
  editor.show = true
}

function openEdit(row: CronJob) {
  editor.editing = row
  editor.name = row.name
  editor.expr = row.expr
  editor.command = row.command_masked ? '' : row.command
  editor.remark = row.remark || ''
  editor.enabled = row.enabled
  editor.show = true
}

async function save() {
  if (!editor.name.trim() || (!editor.command.trim() && !editor.editing?.command_masked)) {
    message.warning('名称和命令不能为空')
    return
  }
  editor.saving = true
  try {
    const body = { name: editor.name, expr: editor.expr, ...(editor.command.trim() ? { command: editor.command } : {}), remark: editor.remark, enabled: editor.enabled }
    if (editor.editing) await cronApi.update(editor.editing.id, body)
    else await cronApi.create(body)
    message.success('已保存并同步到系统 cron')
    editor.show = false
    await jobs.run()
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    editor.saving = false
  }
}

async function toggle(row: CronJob) {
  try {
    const r = await cronApi.toggle(row.id)
    row.enabled = r.enabled
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
    await jobs.run()
  }
}

async function runNow(row: CronJob) {
  try {
    const r = await cronApi.run(row.id)
    message.success('执行任务已创建')
    tasks.openTaskCenter(r)
    await jobs.run()
  } catch (e) {
    message.error('执行失败：' + errorMessage(e))
  }
}

async function remove(row: CronJob) {
  try {
    await cronApi.remove(row.id)
    message.success('任务已删除')
    await jobs.run()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

async function openLogs(row: CronJob) {
  logs.show = true
  logs.job = row
  logs.loading = true
  try {
    logs.lines = await cronApi.logs(row.id)
  } catch (e) {
    message.error('读取日志失败：' + errorMessage(e))
  } finally {
    logs.loading = false
  }
}

const columns = computed<DataTableColumns<CronJob>>(() => [
  {
    title: '名称',
    key: 'name',
    minWidth: 180,
    render: (row) => h('div', null, [h('div', { class: 'job-name' }, row.name), row.remark ? h('div', { class: 'ws-muted job-sub' }, row.remark) : null]),
  },
  { title: 'Cron 表达式', key: 'expr', width: 150, render: (row) => h('span', { class: 'ws-mono' }, row.expr) },
  { title: '命令', key: 'command', minWidth: 260, render: (row) => h('span', { class: 'ws-mono cmd' }, row.command) },
  {
    title: '最近执行',
    key: 'last_run',
    minWidth: 190,
    render: (row) =>
      h('div', null, [
        h('div', null, row.last_run ? formatTime(row.last_run) : '未执行'),
        row.last_status
          ? h(NTag, { size: 'tiny', bordered: false, type: row.last_status === 'success' ? 'success' : 'error' }, { default: () => row.last_status })
          : null,
      ]),
  },
  {
    title: '启用',
    key: 'enabled',
    width: 90,
    render: (row) => h(NSwitch, { value: row.enabled, size: 'small', 'onUpdate:value': () => toggle(row) }),
  },
  {
    title: '操作',
    key: 'actions',
    width: 280,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NButton, { size: 'tiny', secondary: true, onClick: () => runNow(row) }, { icon: () => h(Play, { size: 13 }), default: () => '执行' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => openLogs(row) }, { icon: () => h(FileText, { size: 13 }), default: () => '日志' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => openEdit(row) }, { icon: () => h(Pencil, { size: 13 }), default: () => '编辑' }),
          h(
            NPopconfirm,
            { onPositiveClick: () => remove(row) },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
              default: () => `删除计划任务「${row.name}」并从系统 cron 移除？`,
            },
          ),
        ],
      }),
  },
])

onMounted(() => jobs.run())
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">计划任务</h1>
        <div class="ws-muted head-sub">任务保存后写入系统 cron（root 执行），输出追加到面板日志目录。点击「执行」会立即运行一次，可在<router-link class="ws-link" to="/tasks">后台任务</router-link>查看进度。</div>
      </div>
      <n-space>
        <n-button secondary @click="jobs.run()">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button type="primary" @click="openAdd">
          <template #icon><Plus :size="15" /></template>
          新建任务
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="jobs.error.value" type="error" :show-icon="true" style="margin-bottom: 12px">{{ jobs.error.value }}</n-alert>

    <n-card :bordered="true" content-style="padding: 0">
      <n-data-table
        :columns="columns"
        :data="jobs.data.value || []"
        :loading="jobs.loading.value"
        :row-key="(r: CronJob) => r.id"
        size="small"
        style="min-height: 200px"
      />
    </n-card>

    <n-modal v-model:show="editor.show" preset="card" :title="editor.editing ? '编辑计划任务' : '新建计划任务'" style="width: min(560px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="任务名称">
          <n-input v-model:value="editor.name" placeholder="例如 每日备份网站" />
        </n-form-item>
        <n-form-item label="常用周期">
          <n-select :options="PRESETS" placeholder="选择后填入表达式" @update:value="(v: string) => (editor.expr = v)" />
        </n-form-item>
        <n-form-item label="Cron 表达式（分 时 日 月 周）">
          <n-input v-model:value="editor.expr" class="ws-mono" placeholder="0 3 * * *" />
        </n-form-item>
        <n-form-item label="执行命令">
          <n-input v-model:value="editor.command" type="textarea" :rows="4"  :placeholder="editor.editing?.command_masked ? '命令已隐藏，留空保留原命令' : '/bin/bash /www/backup.sh'" />
        </n-form-item>
        <n-form-item label="备注（可选）">
          <n-input v-model:value="editor.remark" />
        </n-form-item>
        <n-form-item v-if="!editor.editing" label="立即启用">
          <n-switch v-model:value="editor.enabled" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="editor.show = false">取消</n-button>
          <n-button type="primary" :loading="editor.saving" @click="save">保存</n-button>
        </n-space>
      </template>
    </n-modal>

    <n-drawer v-model:show="logs.show" placement="right" :width="640">
      <n-drawer-content :title="`执行日志 · ${logs.job?.name || ''}`" :native-scrollbar="false">
        <n-button size="small" secondary style="margin-bottom: 10px" @click="logs.job && openLogs(logs.job)">刷新</n-button>
        <pre class="log-box">{{ logs.loading ? '加载中…' : logs.lines.join('\n') || '暂无日志' }}</pre>
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.job-name {
  font-weight: 500;
}
.job-sub {
  font-size: 12px;
}
.cmd {
  word-break: break-all;
}
.log-box {
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  padding: 10px;
  font-size: 12px;
  max-height: 70vh;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>

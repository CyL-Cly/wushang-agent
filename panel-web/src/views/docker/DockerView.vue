<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NTabPane,
  NTabs,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Plus, Play, Square, RotateCw, Trash2, FileText, Download } from 'lucide-vue-next'
import { dockerApi } from '../../api/modules'
import { errorMessage } from '../../api/client'
import { useThemeStore } from '../../stores/theme'
import { useTaskStore } from '../../stores/tasks'
import CodeEditor from '../../components/CodeEditor.vue'

const message = useMessage()
const theme = useThemeStore()
const tasks = useTaskStore()

const tab = ref('containers')
const overview = ref<Record<string, any> | null>(null)
const containers = ref<Row[]>([])
const images = ref<Row[]>([])
const networks = ref<Row[]>([])
const volumes = ref<Row[]>([])
const projects = ref<Row[]>([])
const loading = ref(false)

type Row = Record<string, any>

async function loadAll() {
  loading.value = true
  try {
    overview.value = await dockerApi.overview()
    if (!overview.value.installed || !overview.value.running) return
    const [c, i, n, v, p] = await Promise.all([
      dockerApi.containers(),
      dockerApi.images(),
      dockerApi.networks(),
      dockerApi.volumes(),
      dockerApi.compose(),
    ])
    containers.value = c
    images.value = i
    networks.value = n
    volumes.value = v
    projects.value = p
  } catch (e) {
    message.error('读取 Docker 信息失败：' + errorMessage(e))
  } finally {
    loading.value = false
  }
}

async function act(id: string, action: string) {
  try {
    await dockerApi.containerAction(id, action)
    message.success('操作完成')
    await loadAll()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

const logs = reactive({ show: false, name: '', output: '', loading: false })

async function openLogs(row: Row) {
  logs.show = true
  logs.name = row.Names
  logs.loading = true
  try {
    const r = await dockerApi.containerLogs(row.ID, 300)
    logs.output = r.output
  } catch (e) {
    logs.output = '读取日志失败：' + errorMessage(e)
  } finally {
    logs.loading = false
  }
}

const creator = reactive({
  show: false,
  busy: false,
  image: '',
  name: '',
  restart: 'unless-stopped',
  ports: '',
  volumes: '',
  env: '',
  cmd: '',
})

async function submitCreate() {
  if (!creator.image.trim()) {
    message.warning('请填写镜像名称')
    return
  }
  creator.busy = true
  try {
    await dockerApi.createContainer({
      image: creator.image.trim(),
      name: creator.name.trim(),
      restart: creator.restart,
      ports: creator.ports,
      volumes: creator.volumes,
      env: creator.env,
      cmd: creator.cmd,
    })
    message.success('容器已创建')
    creator.show = false
    await loadAll()
  } catch (e) {
    message.error('创建失败：' + errorMessage(e))
  } finally {
    creator.busy = false
  }
}

const puller = reactive({ show: false, image: '', busy: false })

async function submitPull() {
  if (!puller.image.trim()) return
  puller.busy = true
  try {
    const r = await dockerApi.pull(puller.image.trim())
    message.success('拉取镜像任务已创建')
    puller.show = false
    tasks.openTaskCenter(r)
  } catch (e) {
    message.error('拉取失败：' + errorMessage(e))
  } finally {
    puller.busy = false
  }
}

async function removeImage(row: Row) {
  try {
    await dockerApi.removeImage(row.ID, true)
    message.success('镜像已删除')
    await loadAll()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

const compose = reactive({ show: false, name: '', content: '', busy: false, output: '' })

function openCompose(row?: Row) {
  compose.name = row?.name || ''
  compose.content = row?.content || ''
  compose.output = ''
  compose.show = true
}

async function composeAct(action: string) {
  if (!compose.name.trim()) {
    message.warning('请填写项目名称')
    return
  }
  compose.busy = true
  try {
    const r = await dockerApi.composeAction(compose.name.trim(), action, compose.content)
    compose.output = r.output || (r.saved ? '已保存' : r.removed ? '已删除' : '')
    message.success('操作完成')
    if (action === 'save' || action === 'remove') {
      compose.show = action === 'remove' ? false : compose.show
      await loadAll()
    }
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  } finally {
    compose.busy = false
  }
}

const containerColumns = computed<DataTableColumns<Row>>(() => [
  { title: '名称', key: 'Names', minWidth: 160, render: (r) => h('span', { class: 'ws-mono' }, r.Names) },
  { title: '镜像', key: 'Image', minWidth: 160 },
  {
    title: '状态',
    key: 'State',
    width: 150,
    render: (r) =>
      h(NTag, { size: 'small', bordered: false, type: r.State === 'running' ? 'success' : r.State === 'exited' ? 'default' : 'warning' }, {
        default: () => r.Status || r.State,
      }),
  },
  { title: '端口', key: 'Ports', minWidth: 180, render: (r) => r.Ports || '-' },
  { title: '网络', key: 'Networks', minWidth: 110, render: (r) => r.Networks || '-' },
  { title: '创建时间', key: 'CreatedAt', minWidth: 170, render: (r) => r.RunningFor || r.CreatedAt },
  {
    title: '操作',
    key: 'actions',
    width: 300,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NButton, { size: 'tiny', secondary: true, onClick: () => act(row.ID, row.State === 'running' ? 'stop' : 'start') }, {
            icon: () => h(row.State === 'running' ? Square : Play, { size: 13 }),
            default: () => (row.State === 'running' ? '停止' : '启动'),
          }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => act(row.ID, 'restart') }, { icon: () => h(RotateCw, { size: 13 }), default: () => '重启' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => openLogs(row) }, { icon: () => h(FileText, { size: 13 }), default: () => '日志' }),
          h(
            NPopconfirm,
            { onPositiveClick: () => act(row.ID, 'remove') },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
              default: () => `强制删除容器 ${row.Names}（数据卷不会删除），确认继续？`,
            },
          ),
        ],
      }),
  },
])

const imageColumns = computed<DataTableColumns<Row>>(() => [
  { title: '镜像', key: 'Repository', minWidth: 200, render: (r) => `${r.Repository}:${r.Tag}` },
  { title: 'ID', key: 'ID', width: 140, render: (r) => h('span', { class: 'ws-mono' }, r.ID) },
  { title: '大小', key: 'Size', width: 110 },
  { title: '使用中', key: 'Containers', width: 90 },
  { title: '创建时间', key: 'CreatedSince', minWidth: 150 },
  {
    title: '操作',
    key: 'actions',
    width: 110,
    render: (row) =>
      h(
        NPopconfirm,
        { onPositiveClick: () => removeImage(row) },
        {
          trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
          default: () => `强制删除镜像 ${row.Repository}:${row.Tag}？`,
        },
      ),
  },
])

const networkColumns = computed<DataTableColumns<Row>>(() => [
  { title: '名称', key: 'Name', minWidth: 160 },
  { title: '驱动', key: 'Driver', width: 120 },
  { title: '范围', key: 'Scope', width: 100 },
  { title: 'IPv4', key: 'IPv4', width: 80 },
  { title: 'IPv6', key: 'IPv6', width: 80 },
  { title: '内部网络', key: 'Internal', width: 100 },
  { title: 'ID', key: 'ID', minWidth: 140, render: (r) => h('span', { class: 'ws-mono' }, r.ID) },
])

const volumeColumns = computed<DataTableColumns<Row>>(() => [
  { title: '名称', key: 'Name', minWidth: 200, render: (r) => h('span', { class: 'ws-mono' }, r.Name) },
  { title: '驱动', key: 'Driver', width: 120 },
  { title: '挂载点', key: 'Mountpoint', minWidth: 240, render: (r) => r.Mountpoint
    ? h(RouterLink, { class: 'ws-link ws-mono', to: { path: '/files', query: { path: r.Mountpoint } } }, () => r.Mountpoint)
    : '-' },
  { title: '范围', key: 'Scope', width: 100 },
])

const projectColumns = computed<DataTableColumns<Row>>(() => [
  { title: '项目', key: 'name', minWidth: 180 },
  {
    title: '文件', key: 'path', minWidth: 300,
    render: (r) => h(RouterLink, {
      class: 'ws-link ws-mono', title: '打开项目目录',
      to: { path: '/files', query: { path: r.path.slice(0, r.path.lastIndexOf('/')) || '/' } },
    }, () => r.path),
  },
  {
    title: '操作',
    key: 'actions',
    width: 120,
    render: (row) => h(NButton, { size: 'tiny', secondary: true, onClick: () => openCompose(row) }, { default: () => '编辑 / 部署' }),
  },
])

watch(() => tasks.newSuccesses, (completed) => {
  if (completed.some((t) => t.kind === 'docker' || t.lock_key === 'software:docker')) void loadAll()
})
onMounted(loadAll)
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">Docker</h1>
        <div class="ws-muted head-sub">
          管理容器、镜像、网络、数据卷与 Compose 项目。
          <router-link v-if="overview?.running" class="ws-link" to="/software?app=docker">管理 Docker 服务</router-link>
        </div>
      </div>
      <n-space>
        <n-button secondary :loading="loading" @click="loadAll">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button v-if="overview?.running" secondary @click="puller.show = true">
          <template #icon><Download :size="15" /></template>
          拉取镜像
        </n-button>
        <n-button v-if="overview?.running" type="primary" @click="creator.show = true">
          <template #icon><Plus :size="15" /></template>
          创建容器
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="overview && !overview.installed" type="warning" :show-icon="true">
      尚未安装 Docker。<router-link class="ws-link" to="/software?app=docker">去安装 Docker</router-link>
    </n-alert>
    <n-alert v-else-if="overview && !overview.running" type="warning" :show-icon="true">
      Docker 服务未运行或无法连接。<router-link class="ws-link" to="/software?app=docker">去启动服务</router-link>
      <div v-if="overview.error" class="ws-mono">{{ overview.error }}</div>
    </n-alert>

    <template v-else-if="overview">
      <n-card v-if="overview" :bordered="true" size="small" style="margin-bottom: 12px">
        <div class="ov-bar">
          <span>版本：{{ overview.version || '-' }}</span>
          <span>状态：{{ overview.running ? '运行中' : '未运行' }}</span>
          <span v-if="overview.info">容器 {{ overview.info.containers }}（运行 {{ overview.info.running }} / 停止 {{ overview.info.stopped }}）</span>
          <span v-if="overview.info">镜像 {{ overview.info.images }}</span>
          <span>Compose：{{ overview.compose ? '可用' : '不可用' }}</span>
        </div>
      </n-card>

      <n-card :bordered="true" content-style="padding: 12px">
        <n-tabs v-model:value="tab" type="line">
          <n-tab-pane name="containers" tab="容器">
            <n-data-table :columns="containerColumns" :data="containers" :loading="loading" :row-key="(r: Row) => r.ID" size="small" />
          </n-tab-pane>
          <n-tab-pane name="images" tab="镜像">
            <n-data-table :columns="imageColumns" :data="images" :loading="loading" :row-key="(r: Row) => r.ID" size="small" />
          </n-tab-pane>
          <n-tab-pane name="networks" tab="网络">
            <n-data-table :columns="networkColumns" :data="networks" :loading="loading" :row-key="(r: Row) => r.ID" size="small" />
          </n-tab-pane>
          <n-tab-pane name="volumes" tab="数据卷">
            <n-data-table :columns="volumeColumns" :data="volumes" :loading="loading" :row-key="(r: Row) => r.Name" size="small" />
          </n-tab-pane>
          <n-tab-pane name="compose" tab="Compose">
            <n-space style="margin-bottom: 10px">
              <n-button size="small" secondary @click="openCompose()">新建项目</n-button>
            </n-space>
            <n-data-table :columns="projectColumns" :data="projects" :loading="loading" :row-key="(r: Row) => r.name" size="small" />
          </n-tab-pane>
        </n-tabs>
      </n-card>
    </template>

    <!-- 创建容器 -->
    <n-modal v-model:show="creator.show" preset="card" title="创建容器" style="width: min(560px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="镜像">
          <n-input v-model:value="creator.image" placeholder="例如 nginx:latest" />
        </n-form-item>
        <n-form-item label="容器名称（可选）">
          <n-input v-model:value="creator.name" placeholder="仅字母、数字、下划线、点、短横线" />
        </n-form-item>
        <n-form-item label="重启策略">
          <n-select
            v-model:value="creator.restart"
            :options="[
              { label: 'unless-stopped（推荐）', value: 'unless-stopped' },
              { label: 'always', value: 'always' },
              { label: 'on-failure', value: 'on-failure' },
              { label: 'no', value: 'no' },
            ]"
          />
        </n-form-item>
        <n-form-item label="端口映射（每行一个，如 8080:80）">
          <n-input v-model:value="creator.ports" type="textarea" :rows="2" />
        </n-form-item>
        <n-form-item label="目录挂载（每行一个，如 /www/data:/data）">
          <n-input v-model:value="creator.volumes" type="textarea" :rows="2" />
        </n-form-item>
        <n-form-item label="环境变量（每行一个，如 KEY=value）">
          <n-input v-model:value="creator.env" type="textarea" :rows="2" />
        </n-form-item>
        <n-form-item label="启动命令（可选）">
          <n-input v-model:value="creator.cmd" placeholder="例如 sleep 86400" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="creator.show = false">取消</n-button>
          <n-button type="primary" :loading="creator.busy" @click="submitCreate">创建</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 拉取镜像 -->
    <n-modal v-model:show="puller.show" preset="card" title="拉取镜像" style="width: min(420px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="镜像名称">
          <n-input v-model:value="puller.image" placeholder="例如 nginx:1.27" @keyup.enter="submitPull" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="puller.show = false">取消</n-button>
          <n-button type="primary" :loading="puller.busy" @click="submitPull">拉取</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 容器日志 -->
    <n-modal v-model:show="logs.show" preset="card" :title="`容器日志 · ${logs.name}`" style="width: min(900px, 96vw)">
      <pre class="log-box">{{ logs.loading ? '加载中…' : logs.output || '暂无日志' }}</pre>
    </n-modal>

    <!-- Compose -->
    <n-modal v-model:show="compose.show" preset="card" title="Compose 项目" style="width: min(900px, 96vw)">
      <n-form label-placement="top">
        <n-form-item label="项目名称">
          <n-input v-model:value="compose.name" placeholder="仅字母、数字、下划线、点、短横线" />
        </n-form-item>
        <n-form-item label="docker-compose.yml">
          <CodeEditor v-model="compose.content" language="yaml" :dark="theme.isDark" height="380px" />
        </n-form-item>
      </n-form>
      <pre v-if="compose.output" class="log-box">{{ compose.output }}</pre>
      <template #footer>
        <n-space justify="space-between">
          <n-popconfirm @positive-click="composeAct('remove')">
            <template #trigger><n-button type="error" quaternary>删除项目</n-button></template>
            会执行 down 并删除项目目录，确认继续？
          </n-popconfirm>
          <n-space>
            <n-button secondary :loading="compose.busy" @click="composeAct('save')">保存</n-button>
            <n-button secondary :loading="compose.busy" @click="composeAct('ps')">状态</n-button>
            <n-button secondary :loading="compose.busy" @click="composeAct('pull')">拉取镜像</n-button>
            <n-button type="primary" :loading="compose.busy" @click="composeAct('up')">启动</n-button>
            <n-button secondary :loading="compose.busy" @click="composeAct('restart')">重启</n-button>
            <n-button secondary :loading="compose.busy" @click="composeAct('down')">停止</n-button>
          </n-space>
        </n-space>
      </template>
    </n-modal>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.ov-bar {
  display: flex;
  gap: 18px;
  flex-wrap: wrap;
  font-size: 13px;
  color: var(--ws-text-2);
}
.log-box {
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  padding: 10px;
  font-size: 12px;
  max-height: 420px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>

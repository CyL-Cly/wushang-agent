<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from 'vue'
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
  NSpace,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Download, Play, Square, RotateCw, Trash2 } from 'lucide-vue-next'
import { settingsApi, softwareApi } from '../../api/modules'
import { errorMessage } from '../../api/client'

const message = useMessage()
type Row = Record<string, any>

const data = ref<Row | null>(null)
const webserver = ref('auto')
const loading = ref(false)
const installer = reactive({ show: false, id: '', title: '', version: '22.12.0', busy: false })

const SERVICES = [
  { id: 'openresty', name: 'OpenResty' },
  { id: 'nginx', name: 'Nginx' },
  { id: 'redis', name: 'Redis' },
  { id: 'docker', name: 'Docker' },
  { id: 'nodejs', name: 'Node.js' },
]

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

function openInstall(id: string) {
  installer.id = id
  installer.title = SERVICES.find((s) => s.id === id)?.name || id
  installer.version = '22.12.0'
  installer.show = true
}

async function confirmInstall() {
  installer.busy = true
  try {
    const body: Row = { id: installer.id }
    if (installer.id === 'nodejs') body.version = installer.version
    await softwareApi.install(body)
    message.success('安装任务已创建，可在后台任务查看进度')
    installer.show = false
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

async function uninstall(id: string) {
  try {
    await softwareApi.uninstall({ id })
    message.success('卸载任务已创建')
    await load()
  } catch (e) {
    message.error('卸载失败：' + errorMessage(e))
  }
}

async function installTool(pkg: string) {
  try {
    await softwareApi.install({ id: 'tool', package: pkg })
    message.success(`安装 ${pkg} 的任务已创建`)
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
        ? h('span', { class: 'ws-muted' }, '-')
        : h(NButton, { size: 'tiny', secondary: true, onClick: () => installTool(row.id) }, { icon: () => h(Download, { size: 13 }), default: () => '安装' }),
  },
])

onMounted(load)
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">软件商店</h1>
        <div class="ws-muted head-sub">受控软件目录：安装与卸载均以任务形式执行，可在后台任务查看进度与日志。</div>
      </div>
      <n-button secondary :loading="loading" @click="load">
        <template #icon><RefreshCw :size="15" /></template>
        刷新
      </n-button>
    </div>

    <n-alert type="info" :show-icon="true" style="margin-bottom: 12px">
      当前 Web 服务器：{{ webserver === 'auto' ? '自动选择' : webserver }}
      <n-space style="margin-left: 12px" :size="6">
        <n-button size="tiny" quaternary @click="switchWebServer('auto')">自动</n-button>
        <n-button size="tiny" quaternary :disabled="!data?.openresty?.installed" @click="switchWebServer('openresty')">OpenResty</n-button>
        <n-button size="tiny" quaternary :disabled="!data?.nginx?.installed" @click="switchWebServer('nginx')">Nginx</n-button>
      </n-space>
    </n-alert>

    <div class="svc-grid">
      <n-card v-for="s in SERVICES" :key="s.id" :bordered="true" size="small" :title="s.name">
        <template v-if="data?.[s.id]">
          <div class="svc-line">
            <span>状态</span>
            <n-tag size="small" :bordered="false" :type="data[s.id].installed ? 'success' : 'default'">
              {{ data[s.id].installed ? '已安装' : '未安装' }}
            </n-tag>
          </div>
          <div class="svc-line">
            <span>版本</span>
            <span class="ws-mono">{{ data[s.id].version || '-' }}</span>
          </div>
          <div v-if="'running' in data[s.id]" class="svc-line">
            <span>服务</span>
            <n-tag size="small" :bordered="false" :type="data[s.id].running ? 'success' : 'warning'">
              {{ data[s.id].running ? '运行中' : '未运行' }}
            </n-tag>
          </div>
          <div v-if="data[s.id].versions?.length" class="svc-line">
            <span>已装版本</span>
            <span class="ws-mono">{{ data[s.id].versions.join('、') }}</span>
          </div>
          <n-space style="margin-top: 10px" :size="6">
            <template v-if="!data[s.id].installed">
              <n-button size="small" type="primary" @click="openInstall(s.id)">
                <template #icon><Download :size="14" /></template>
                安装
              </n-button>
            </template>
            <template v-else>
              <n-button v-if="s.id !== 'nodejs'" size="small" secondary @click="act(s.id, 'start')">
                <template #icon><Play :size="13" /></template>
                启动
              </n-button>
              <n-button v-if="s.id !== 'nodejs'" size="small" quaternary @click="act(s.id, 'stop')">
                <template #icon><Square :size="13" /></template>
                停止
              </n-button>
              <n-button v-if="s.id !== 'nodejs'" size="small" quaternary @click="act(s.id, 'restart')">
                <template #icon><RotateCw :size="13" /></template>
                重启
              </n-button>
              <n-popconfirm @positive-click="uninstall(s.id)">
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

    <n-card :bordered="true" title="系统工具" style="margin-top: 12px" content-style="padding: 0">
      <n-data-table :columns="toolColumns" :data="data?.tools || []" :row-key="(r: Row) => r.id" size="small" />
    </n-card>

    <n-modal v-model:show="installer.show" preset="card" :title="`安装 ${installer.title}`" style="width: min(440px, 94vw)">
      <n-form label-placement="top">
        <n-form-item v-if="installer.id === 'nodejs'" label="版本号">
          <n-input v-model:value="installer.version" placeholder="例如 22.12.0" />
        </n-form-item>
        <n-alert v-if="installer.id === 'openresty' || installer.id === 'nginx'" type="info" :show-icon="true">
          将从上游获取最新可用版本并编译安装，耗时较长；安装完成后自动写入服务单元并启动。
        </n-alert>
        <n-alert v-if="installer.id === 'redis' || installer.id === 'docker'" type="info" :show-icon="true">
          通过系统软件源安装并设置开机自启。
        </n-alert>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="installer.show = false">取消</n-button>
          <n-button type="primary" :loading="installer.busy" @click="confirmInstall">开始安装</n-button>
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
.svc-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
  gap: 12px;
}
.svc-line {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  font-size: 13px;
  padding: 4px 0;
}
</style>

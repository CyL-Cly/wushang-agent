<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { onBeforeRouteUpdate, useRoute } from 'vue-router'
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NCheckboxGroup,
  NCollapse,
  NCollapseItem,
  NDescriptions,
  NDescriptionsItem,
  NEmpty,
  NInput,
  NPopconfirm,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  useMessage,
} from 'naive-ui'
import { RefreshCw, Play, Square, RotateCw, Power, CheckCircle2, History, Trash2, ArrowLeftRight, Undo2 } from 'lucide-vue-next'
import {
  webserverApi,
  type ConfigRevision,
  type WebServerModuleCatalog,
  type WebServerStatus,
  type WebServerVersions,
} from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useThemeStore } from '../../stores/theme'
import { useTaskStore } from '../../stores/tasks'
import CodeEditor from '../../components/CodeEditor.vue'
import { useUnsavedGuard } from '../../composables/useUnsavedGuard'

const message = useMessage()
const theme = useThemeStore()
const tasks = useTaskStore()
const route = useRoute()

function serverId(id: unknown) {
  return id === 'nginx' || id === 'openresty' ? id : ''
}
const requestedServer = computed(() => serverId(route.query.server))
const currentId = ref<string>(requestedServer.value || 'openresty')
const activeId = ref('')
const status = ref<WebServerStatus | null>(null)
const versions = ref<WebServerVersions | null>(null)
const catalog = ref<WebServerModuleCatalog | null>(null)
const history = ref<ConfigRevision[]>([])
const busy = ref('')
const output = ref('')
const loading = ref(false)

const install = reactive({
  version: '',
  modules: [] as string[],
  addons: [] as string[],
  customModulesText: '',
  submitting: false,
  taskId: '' as string,
})

const config = reactive({ show: false, path: '', content: '', saving: false, testing: false, output: '' })
const baseline = ref<string | null>(null)
const dirty = computed(() => baseline.value !== null && config.content !== baseline.value)
const confirmLeave = useUnsavedGuard({ dirty, onSave: saveConfig })
const revision = reactive({ show: false, ts: 0, content: '', loading: false })

const installed = computed(() => !!status.value?.installed)
const upstreamOptions = computed(() => (versions.value?.upstream || []).map((v) => ({ label: v, value: v })))
const autostartOn = computed(() => status.value?.autostart === 'enabled')
const isOpenResty = computed(() => currentId.value === 'openresty')
const serverAddons = computed(() => (catalog.value?.addons || []).filter((a) => a.servers.includes(currentId.value)))

function applyCatalogDefaults() {
  if (!catalog.value) return
  install.modules = [...(catalog.value.module_defaults?.[currentId.value] ?? catalog.value.defaults)]
  install.addons = [...(catalog.value.addon_defaults?.[currentId.value] || [])]
}

function parseCustomModules(): string[] {
  return install.customModulesText
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)
}

async function loadActive() {
  try {
    const info = await webserverApi.active()
    activeId.value = info.id || ''
    if (!requestedServer.value && !status.value && (info.id === 'openresty' || info.id === 'nginx')) currentId.value = info.id
  } catch (e) {
    message.error('获取当前 Web 服务器失败：' + errorMessage(e))
  }
}

async function load() {
  loading.value = true
  try {
    const [st, vs] = await Promise.all([webserverApi.status(currentId.value), webserverApi.versions(currentId.value)])
    status.value = st
    versions.value = vs
    if (!install.version && vs.latest) install.version = vs.latest
    history.value = st.installed ? (await webserverApi.configHistory(currentId.value)).items : []
  } catch (e) {
    message.error('加载失败：' + errorMessage(e))
  } finally {
    loading.value = false
  }
}

async function loadCatalog() {
  try {
    const c = await webserverApi.modules()
    catalog.value = c
    applyCatalogDefaults()
  } catch (e) {
    message.error('读取模块目录失败：' + errorMessage(e))
  }
}

async function act(action: string) {
  busy.value = action
  output.value = ''
  try {
    const r = await webserverApi.action(currentId.value, action)
    output.value = r.output || ''
    message.success('操作已完成')
    await load()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  } finally {
    busy.value = ''
  }
}

async function toggleAutostart(enable: boolean) {
  busy.value = 'autostart'
  try {
    await webserverApi.autostart(currentId.value, enable)
    message.success(enable ? '已设置开机自启' : '已取消开机自启')
    await load()
  } catch (e) {
    message.error('设置失败：' + errorMessage(e))
  } finally {
    busy.value = ''
  }
}

async function submitInstall() {
  install.submitting = true
  try {
    const r = await webserverApi.install({
      id: currentId.value,
      version: install.version,
      modules: install.modules,
      addons: install.addons,
      custom_modules: parseCustomModules(),
    })
    install.taskId = String(r.id || '')
    message.success('安装任务已创建')
    tasks.openTaskCenter(r)
  } catch (e) {
    message.error('创建安装任务失败：' + errorMessage(e))
  } finally {
    install.submitting = false
  }
}

async function switchVersion(version: string) {
  busy.value = 'switch'
  output.value = ''
  try {
    await webserverApi.switchVersion(currentId.value, version)
    message.success(`已切换到 ${version}`)
    await load()
  } catch (e) {
    message.error('切换失败：' + errorMessage(e))
  } finally {
    busy.value = ''
  }
}

async function rollback() {
  busy.value = 'rollback'
  output.value = ''
  try {
    const r = await webserverApi.rollback(currentId.value)
    message.success(`已回滚到 ${r.current || '上一版本'}`)
    await load()
  } catch (e) {
    message.error('回滚失败：' + errorMessage(e))
  } finally {
    busy.value = ''
  }
}

async function removeVersion(version: string) {
  busy.value = 'remove'
  try {
    await webserverApi.removeVersion(currentId.value, version)
    message.success(`已删除版本 ${version}`)
    await load()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  } finally {
    busy.value = ''
  }
}

async function openConfig() {
  if (dirty.value) {
    config.show = true
    return
  }
  const id = currentId.value
  try {
    const r = await webserverApi.config(id)
    if (id !== currentId.value || dirty.value) return
    config.path = r.path
    config.content = r.content
    baseline.value = r.content
    config.output = ''
    config.show = true
  } catch (e) {
    message.error('读取配置失败：' + errorMessage(e))
  }
}

async function testDraft() {
  config.testing = true
  try {
    const r = await webserverApi.testConfig(currentId.value, config.content)
    config.output = r.output || ''
    if (r.ok) message.success('语法检查通过')
    else message.error('语法检查未通过')
  } catch (e) {
    message.error('检查失败：' + errorMessage(e))
  } finally {
    config.testing = false
  }
}

async function saveConfig(): Promise<boolean> {
  if (config.saving || baseline.value === null) return false
  const id = currentId.value
  const content = config.content
  config.saving = true
  try {
    const r = await webserverApi.saveConfig(id, content)
    if (id !== currentId.value) return false
    baseline.value = content
    config.output = r.output || ''
    message.success('配置已保存并通过语法检查')
    await load()
    return !dirty.value
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
    return false
  } finally {
    config.saving = false
  }
}

async function viewRevision(ts: number) {
  revision.loading = true
  try {
    const r = await webserverApi.configRevision(currentId.value, ts)
    revision.ts = r.ts
    revision.content = r.content
    revision.show = true
  } catch (e) {
    message.error('读取历史版本失败：' + errorMessage(e))
  } finally {
    revision.loading = false
  }
}

async function restoreRevision(ts: number) {
  busy.value = 'restore'
  try {
    const r = await webserverApi.restoreConfig(currentId.value, ts)
    output.value = r.output || ''
    message.success('已恢复该版本并重启服务')
    revision.show = false
    if (config.show) await openConfig()
    await load()
  } catch (e) {
    message.error('恢复失败：' + errorMessage(e))
  } finally {
    busy.value = ''
  }
}

// Changing servers replaces the editor without unmounting this route.
async function selectServer(value: unknown) {
  const id = serverId(value)
  if (id && id !== currentId.value && await confirmLeave()) currentId.value = id
}
onBeforeRouteUpdate((to) => {
  const id = serverId(to.query.server)
  if (id && id !== requestedServer.value && id !== currentId.value) return confirmLeave(to)
})
watch(requestedServer, (id) => {
  if (id) currentId.value = id
})
watch(() => tasks.newSuccesses, (completed) => {
  if (completed.some((t) => t.kind === 'compile')) {
    void loadActive()
    void load()
  }
})

watch(currentId, async () => {
  install.taskId = ''
  install.version = ''
  config.show = false
  baseline.value = null
  revision.show = false
  output.value = ''
  applyCatalogDefaults()
  await load()
})

onMounted(async () => {
  await loadActive()
  await loadCatalog()
  await load()
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">Web 服务器</h1>
        <div class="ws-muted head-sub">
          Nginx 与 OpenResty 可同时安装。<router-link class="ws-link" to="/sites">网站配置</router-link>写入当前生效的服务器，可在<router-link class="ws-link" :to="{ path: '/software', query: { app: currentId } }">软件商店</router-link>切换。
        </div>
      </div>
      <n-space align="center">
        <n-radio-group :value="currentId" size="medium" @update:value="selectServer">
          <n-radio-button value="openresty">OpenResty</n-radio-button>
          <n-radio-button value="nginx">Nginx</n-radio-button>
        </n-radio-group>
        <n-button secondary :loading="loading" @click="load">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="!installed" type="warning" :show-icon="true" style="margin-bottom: 12px">
      当前服务器尚未安装 {{ isOpenResty ? 'OpenResty' : 'Nginx' }}，可在下方「版本管理」中指定版本编译安装。
    </n-alert>
    <n-alert v-if="activeId && activeId !== currentId" type="info" :show-icon="true" style="margin-bottom: 12px">
      站点配置当前写入 {{ activeId === 'openresty' ? 'OpenResty' : 'Nginx' }}；此处仅管理 {{ isOpenResty ? 'OpenResty' : 'Nginx' }} 自身。
    </n-alert>

    <!-- 运行状态 -->
    <n-card v-if="status" :bordered="true" title="运行状态">
      <n-descriptions :column="2" label-placement="left" size="small">
        <n-descriptions-item label="服务">{{ status.display || '-' }}</n-descriptions-item>
        <n-descriptions-item label="运行版本">{{ status.version || '-' }}</n-descriptions-item>
        <n-descriptions-item label="运行状态">
          <n-tag size="small" :bordered="false" :type="status.running ? 'success' : 'error'">
            {{ status.running ? `运行中（PID ${status.pid}）` : '未运行' }}
          </n-tag>
        </n-descriptions-item>
        <n-descriptions-item label="开机自启">
          <n-switch
            :value="autostartOn"
            :disabled="!installed || busy === 'autostart'"
            @update:value="toggleAutostart"
          />
          <span class="ws-muted" style="margin-left: 8px">{{ status.autostart || '-' }}</span>
        </n-descriptions-item>
        <n-descriptions-item label="服务单元">{{ status.unit }}</n-descriptions-item>
        <n-descriptions-item label="连接数">
          {{ status.connections }}（已建立 {{ status.connections_established }}）
        </n-descriptions-item>
        <n-descriptions-item label="主配置">{{ status.config_path }}</n-descriptions-item>
        <n-descriptions-item label="可执行文件">{{ status.bin }}</n-descriptions-item>
      </n-descriptions>

      <n-space style="margin-top: 14px">
        <n-button type="primary" :disabled="!installed" :loading="busy === 'start'" @click="act('start')">
          <template #icon><Play :size="15" /></template>
          启动
        </n-button>
        <n-button secondary :disabled="!installed" :loading="busy === 'stop'" @click="act('stop')">
          <template #icon><Square :size="15" /></template>
          停止
        </n-button>
        <n-button secondary :disabled="!installed" :loading="busy === 'reload'" @click="act('reload')">
          <template #icon><RotateCw :size="15" /></template>
          平滑重载
        </n-button>
        <n-button secondary :disabled="!installed" :loading="busy === 'restart'" @click="act('restart')">
          <template #icon><Power :size="15" /></template>
          重启
        </n-button>
        <n-button secondary :disabled="!installed" @click="act('test')">
          <template #icon><CheckCircle2 :size="15" /></template>
          配置语法检查
        </n-button>
        <n-button secondary :disabled="!installed" @click="openConfig">编辑主配置</n-button>
      </n-space>

      <pre v-if="output" class="out-box">{{ output }}</pre>
    </n-card>

    <!-- 版本管理 -->
    <n-card v-if="versions" :bordered="true" title="版本管理" style="margin-top: 12px">
      <n-descriptions :column="3" label-placement="left" size="small">
        <n-descriptions-item label="当前版本">{{ versions.current || '-' }}</n-descriptions-item>
        <n-descriptions-item label="可回滚版本">{{ versions.previous || '-' }}</n-descriptions-item>
        <n-descriptions-item label="上游最新">{{ versions.latest || '-' }}</n-descriptions-item>
      </n-descriptions>

      <n-alert v-if="versions.error" type="warning" :show-icon="true" style="margin: 10px 0">
        {{ versions.error }}
      </n-alert>

      <div class="section-title">已安装版本</div>
      <div v-if="versions.stored.length" class="ver-list">
        <div v-for="v in versions.stored" :key="v.version" class="ver-row">
          <div>
            <span class="ws-mono">{{ v.version }}</span>
            <n-tag v-if="v.current" size="small" type="success" :bordered="false" style="margin-left: 8px">使用中</n-tag>
          </div>
          <n-space>
            <n-popconfirm @positive-click="switchVersion(v.version)">
              <template #trigger>
                <n-button size="small" secondary :disabled="v.current" :loading="busy === 'switch'">
                  <template #icon><ArrowLeftRight :size="14" /></template>
                  切换
                </n-button>
              </template>
              切换到 {{ v.version }}？会先备份当前版本，配置检查或启动失败时自动恢复。
            </n-popconfirm>
            <n-popconfirm @positive-click="removeVersion(v.version)">
              <template #trigger>
                <n-button size="small" quaternary :disabled="v.current" :loading="busy === 'remove'">
                  <template #icon><Trash2 :size="14" /></template>
                  删除
                </n-button>
              </template>
              删除版本 {{ v.version }} 的程序文件？配置与日志不受影响。
            </n-popconfirm>
          </n-space>
        </div>
      </div>
      <n-empty v-else description="暂无已保存的版本快照" size="small" style="margin: 8px 0" />

      <n-space style="margin-top: 10px">
        <n-popconfirm @positive-click="rollback">
          <template #trigger>
            <n-button secondary :disabled="!versions.previous" :loading="busy === 'rollback'">
              <template #icon><Undo2 :size="15" /></template>
              回滚到上一版本
            </n-button>
          </template>
          回滚到 {{ versions.previous || '-' }}？
        </n-popconfirm>
      </n-space>

      <div class="section-title">安装指定版本</div>
      <div class="install-grid">
        <div>
          <div class="ws-muted field-label">版本</div>
          <n-select
            v-if="upstreamOptions.length"
            v-model:value="install.version"
            :options="upstreamOptions"
            filterable
            placeholder="选择上游版本"
          />
          <n-input v-else v-model:value="install.version" placeholder="手动输入版本号，例如 1.26.3" />
        </div>
        <div>
          <div class="ws-muted field-label">常用扩展模块（{{ isOpenResty ? 'OpenResty' : 'Nginx' }}）</div>
          <div v-if="isOpenResty" class="ws-muted" style="font-size: 12px; margin-bottom: 4px">
            OpenResty 内置 Lua、echo、headers-more 和 set-misc。默认新装时，443 端口会拒绝未携带 SNI 或域名未匹配的 TLS 握手。
          </div>
          <n-checkbox-group v-model:value="install.addons">
            <div class="mod-grid">
              <div v-for="a in serverAddons" :key="a.id" class="mod-item">
                <n-checkbox :value="a.id" :label="a.name" />
                <div class="ws-muted mod-desc">{{ a.desc }}</div>
              </div>
            </div>
          </n-checkbox-group>
        </div>
      </div>

      <div class="ws-muted field-label" style="margin-top: 10px">编译模块</div>
      <n-checkbox-group v-model:value="install.modules">
        <div class="mod-grid">
          <div v-for="m in catalog?.modules || []" :key="m.id" class="mod-item">
            <n-checkbox :value="m.id" :label="m.name" />
            <div class="ws-muted mod-desc">{{ m.desc }}</div>
          </div>
        </div>
      </n-checkbox-group>

      <div class="ws-muted field-label" style="margin-top: 10px">添加模块（自定义）</div>
      <n-input
        v-model:value="install.customModulesText"
        type="textarea"
        :autosize="{ minRows: 2, maxRows: 5 }"
        placeholder="每行一个：服务器上的源码目录绝对路径，例如 /root/nginx-http-concat；或 .tar.gz / .tgz / .zip 下载地址"
      />
      <div class="ws-muted" style="font-size: 12px; margin-top: 4px">
        本地路径直接作为 --add-module 编译；下载地址会在编译前自动下载并解压到 /www/server/src 后编译。
      </div>

      <n-space style="margin-top: 12px" align="center">
        <n-button type="primary" :loading="install.submitting" @click="submitInstall">编译安装并启用</n-button>
        <n-button v-if="install.taskId" quaternary @click="tasks.openTaskCenter(install.taskId)">
          查看后台任务 #{{ install.taskId }}
        </n-button>
        <span class="ws-muted">安装会先编译到临时目录，校验通过后才切换；失败自动恢复原版本。</span>
      </n-space>
    </n-card>

    <!-- 编译参数与已启用模块 -->
    <n-card v-if="status?.installed" :bordered="true" title="编译参数与模块" style="margin-top: 12px">
      <div class="ws-muted field-label">已启用模块</div>
      <n-space v-if="status.modules?.length" size="small" style="margin-bottom: 10px">
        <n-tag v-for="m in status.modules" :key="m" size="small" :bordered="false">{{ m }}</n-tag>
      </n-space>
      <div v-else class="ws-muted" style="margin-bottom: 10px">未能从编译参数解析出模块信息。</div>
      <n-collapse>
        <n-collapse-item title="查看完整编译参数" name="args">
          <pre class="out-box">{{ (status.compile_args || []).join('\n') || '-' }}</pre>
        </n-collapse-item>
      </n-collapse>
    </n-card>

    <!-- 主配置 -->
    <n-card v-if="config.show" :bordered="true" style="margin-top: 12px" :title="`主配置 · ${config.path}`">
      <CodeEditor v-model="config.content" language="ini" :dark="theme.isDark" height="520px" @save="saveConfig" />
      <n-space style="margin-top: 10px">
        <n-button type="primary" :loading="config.saving" @click="saveConfig">保存并检查</n-button>
        <n-button secondary :loading="config.testing" @click="testDraft">仅检查当前内容</n-button>
        <n-button quaternary @click="config.show = false">收起</n-button>
      </n-space>
      <n-alert type="info" :show-icon="true" style="margin-top: 10px">
        保存时会先执行语法检查，检查失败自动恢复原配置；每次保存都会写入配置历史。
      </n-alert>
      <pre v-if="config.output" class="out-box">{{ config.output }}</pre>
    </n-card>

    <!-- 配置历史 -->
    <n-card v-if="installed" :bordered="true" title="主配置历史" style="margin-top: 12px">
      <template #header-extra>
        <n-button size="small" quaternary @click="load">
          <template #icon><History :size="14" /></template>
          刷新
        </n-button>
      </template>
      <div v-if="history.length" class="ver-list">
        <div v-for="h in history" :key="`${h.ts}-${h.note}`" class="ver-row">
          <div>
            <span class="ws-mono">{{ formatTime(h.ts) }}</span>
            <n-tag size="small" :bordered="false" style="margin-left: 8px">{{ h.note }}</n-tag>
            <span class="ws-muted" style="margin-left: 8px">{{ h.size }} 字节</span>
          </div>
          <n-space>
            <n-button size="small" secondary :loading="revision.loading" @click="viewRevision(h.ts)">查看</n-button>
            <n-popconfirm @positive-click="restoreRevision(h.ts)">
              <template #trigger>
                <n-button size="small" quaternary :loading="busy === 'restore'">恢复</n-button>
              </template>
              用该版本覆盖当前主配置？会先执行语法检查，失败时自动还原。
            </n-popconfirm>
          </n-space>
        </div>
      </div>
      <n-empty v-else description="暂无历史版本，保存主配置后自动生成" size="small" />
      <div v-if="revision.show" class="rev-box">
        <div class="ws-muted field-label">历史版本 {{ formatTime(revision.ts) }}</div>
        <pre class="out-box">{{ revision.content }}</pre>
      </div>
    </n-card>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.section-title {
  font-weight: 600;
  font-size: 13px;
  margin: 14px 0 8px;
}
.field-label {
  font-size: 12px;
  margin-bottom: 6px;
}
.install-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 12px;
}
.mod-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 8px 12px;
}
.mod-desc {
  font-size: 12px;
  padding-left: 24px;
}
.ver-list {
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  overflow: hidden;
}
.ver-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 10px;
  border-bottom: 1px solid var(--ws-border);
}
.ver-row:last-child {
  border-bottom: none;
}
.out-box {
  margin-top: 12px;
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  padding: 10px;
  font-size: 12px;
  max-height: 260px;
  overflow: auto;
  white-space: pre-wrap;
}
.rev-box {
  margin-top: 12px;
}
</style>

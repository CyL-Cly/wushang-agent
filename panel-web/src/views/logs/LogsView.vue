<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import {
  NAlert,
  NButton,
  NCard,
  NEmpty,
  NIcon,
  NInput,
  NInputNumber,
  NPopconfirm,
  NSpace,
  NSwitch,
  NTabPane,
  NTabs,
  NTag,
  useMessage,
} from 'naive-ui'
import { ArrowDownToLine, Copy, Eraser, RefreshCw, Search } from 'lucide-vue-next'
import { logApi } from '../../api/modules'
import { errorMessage, formatBytes, formatTime } from '../../api/client'

const message = useMessage()

interface LogFile {
  name: string
  path: string
  size: number
  mtime: number
}
interface LogGroup {
  name: string
  files: LogFile[]
}

const groups = ref<LogGroup[]>([])
const fileFilter = ref('')
const selected = ref<LogFile | null>(null)
const lines = ref<string[]>([])
const grep = ref('')
const lineCount = ref(300)
const loading = ref(false)
const dmesg = ref('')
const autoRefresh = ref(false)
const logBoxEl = ref<HTMLPreElement | null>(null)
let timer: number | null = null

const filteredGroups = computed(() => {
  const q = fileFilter.value.trim().toLowerCase()
  if (!q) return groups.value
  return groups.value
    .map((g) => ({
      name: g.name,
      files: g.files.filter((f) => f.name.toLowerCase().includes(q) || g.name.toLowerCase().includes(q)),
    }))
    .filter((g) => g.files.length > 0)
})

const flat = computed(() => groups.value.flatMap((g) => g.files.map((f) => ({ group: g.name, file: f }))))
const totalFileCount = computed(() => flat.value.length)

async function loadGroups() {
  try {
    groups.value = await logApi.list()
  } catch (e) {
    message.error('读取日志列表失败：' + errorMessage(e))
  }
}

async function open(file: LogFile) {
  selected.value = file
  await tail()
}

async function tail(scrollBottom = false) {
  if (!selected.value) return
  loading.value = true
  try {
    const r = await logApi.tail(selected.value.path, lineCount.value, grep.value)
    lines.value = r.lines
    if (scrollBottom) {
      await nextTick()
      scrollToBottom()
    }
  } catch (e) {
    lines.value = []
    message.error('读取日志失败：' + errorMessage(e))
  } finally {
    loading.value = false
  }
}

function scrollToBottom() {
  if (logBoxEl.value) logBoxEl.value.scrollTop = logBoxEl.value.scrollHeight
}

async function copyLog() {
  const text = lines.value.join('\n')
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    message.success('日志已复制')
  } catch {
    message.warning('复制失败，请手动选择复制')
  }
}

async function clear() {
  if (!selected.value) return
  try {
    await logApi.clear(selected.value.path)
    message.success('日志已清空')
    await tail()
    await loadGroups()
  } catch (e) {
    message.error('清空失败：' + errorMessage(e))
  }
}

async function loadDmesg() {
  try {
    const r = await logApi.dmesg()
    dmesg.value = String((r as any).output || '')
  } catch (e) {
    message.error('读取 dmesg 失败：' + errorMessage(e))
  }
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
      if (!document.hidden && selected.value) void tail(true)
    }, 3000)
  }
})

onMounted(() => {
  window.addEventListener('ws:refresh', loadGroups)
  void loadGroups()
})

onBeforeUnmount(() => {
  stopTimer()
  window.removeEventListener('ws:refresh', loadGroups)
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">日志</h1>
        <div class="ws-muted head-sub">查看面板、<router-link class="ws-link" to="/sites">网站</router-link>与<router-link class="ws-link" to="/services">系统服务</router-link>的日志，支持关键词过滤、自动刷新与一键复制。</div>
      </div>
      <n-button secondary @click="loadGroups">
        <template #icon><RefreshCw :size="15" /></template>
        刷新列表
      </n-button>
    </div>

    <div class="log-layout">
      <n-card :bordered="true" size="small" class="log-side">
        <div class="side-search">
          <n-input v-model:value="fileFilter" size="small" clearable placeholder="搜索日志文件…">
            <template #prefix><n-icon :component="Search" :size="13" /></template>
          </n-input>
          <n-tag size="tiny" :bordered="false" style="flex: none">{{ totalFileCount }} 个</n-tag>
        </div>
        <n-empty v-if="!filteredGroups.length" description="暂无匹配的日志文件" style="padding: 20px 0" />
        <div v-for="g in filteredGroups" :key="g.name" class="group">
          <div class="group-name">{{ g.name }}</div>
          <div
            v-for="f in g.files"
            :key="f.path"
            class="file-item"
            :class="{ active: selected?.path === f.path }"
            @click="open(f)"
          >
            <span class="file-name">{{ f.name }}</span>
            <span class="ws-muted file-size ws-num">{{ formatBytes(f.size) }}</span>
          </div>
        </div>
      </n-card>

      <n-card :bordered="true" size="small" class="log-main">
        <n-tabs type="line">
          <n-tab-pane name="file" tab="日志内容">
            <n-alert v-if="!selected" type="info" :show-icon="true">请在左侧选择日志文件。</n-alert>
            <template v-else>
              <div class="ws-muted file-path ws-mono">
                {{ selected.path }} · {{ formatBytes(selected.size) }} · {{ formatTime(selected.mtime) }}
                <router-link v-if="selected.path.startsWith('/')" class="ws-link"
                  :to="{ path: '/files', query: { path: selected.path.slice(0, selected.path.lastIndexOf('/')) || '/' } }">
                  打开所在目录
                </router-link>
              </div>
              <div class="log-toolbar">
                <n-space :size="6" align="center" wrap>
                  <n-input v-model:value="grep" size="small" placeholder="过滤关键词" clearable style="width: 210px" @keyup.enter="tail(false)" />
                  <n-input-number v-model:value="lineCount" size="small" :min="50" :max="5000" :step="50" style="width: 120px" />
                  <n-button size="small" secondary :loading="loading" @click="tail(false)">刷新</n-button>
                </n-space>
                <n-space :size="6" align="center" wrap>
                  <span class="ws-muted" style="font-size: 12px">自动刷新 (3s)</span>
                  <n-switch v-model:value="autoRefresh" size="small" />
                  <n-button size="small" quaternary title="滚动到底部" @click="scrollToBottom">
                    <template #icon><ArrowDownToLine :size="14" /></template>
                  </n-button>
                  <n-button size="small" quaternary title="复制日志内容" @click="copyLog">
                    <template #icon><Copy :size="14" /></template>
                    复制
                  </n-button>
                  <n-popconfirm @positive-click="clear">
                    <template #trigger>
                      <n-button size="small" quaternary type="error">
                        <template #icon><Eraser :size="14" /></template>
                        清空
                      </n-button>
                    </template>
                    清空该日志文件内容？
                  </n-popconfirm>
                </n-space>
              </div>
              <pre ref="logBoxEl" class="log-box ws-mono">{{ lines.join('\n') || '（无内容）' }}</pre>
            </template>
          </n-tab-pane>
          <n-tab-pane name="dmesg" tab="内核日志">
            <n-button size="small" secondary style="margin-bottom: 8px" @click="loadDmesg">加载 dmesg</n-button>
            <pre class="log-box ws-mono">{{ dmesg || '点击「加载 dmesg」获取内核日志' }}</pre>
          </n-tab-pane>
          <n-tab-pane name="files" tab="全部文件">
            <div v-for="item in flat" :key="item.file.path" class="flat-row" @click="open(item.file)">
              <span>{{ item.group }} / {{ item.file.name }}</span>
              <span class="ws-muted ws-num">{{ formatBytes(item.file.size) }}</span>
            </div>
          </n-tab-pane>
        </n-tabs>
      </n-card>
    </div>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 12.5px;
  margin-top: 3px;
}
.log-layout {
  display: grid;
  grid-template-columns: 270px 1fr;
  gap: 12px;
  align-items: start;
}
@media (max-width: 900px) {
  .log-layout {
    grid-template-columns: 1fr;
  }
}
.log-side {
  max-height: 74vh;
  overflow: auto;
}
.side-search {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 10px;
}
.group {
  margin-bottom: 10px;
}
.group-name {
  font-size: 11.5px;
  font-weight: 700;
  color: var(--ws-text-2);
  margin-bottom: 4px;
  padding: 0 6px;
}
.file-item,
.flat-row {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  padding: 5px 8px;
  border-radius: 5px;
  cursor: pointer;
  font-size: 12.5px;
}
.file-item:hover,
.flat-row:hover {
  background: var(--ws-bg-2);
}
.file-item.active {
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  font-weight: 600;
}
.file-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.file-size {
  font-size: 11.5px;
  flex: none;
}
.file-path {
  font-size: 12px;
  margin-bottom: 8px;
}
.log-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}
.log-box {
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  border-radius: 7px;
  padding: 12px;
  font-size: 12px;
  line-height: 1.55;
  max-height: 62vh;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>

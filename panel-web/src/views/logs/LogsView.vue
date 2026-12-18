<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
  NAlert,
  NButton,
  NCard,
  NEmpty,
  NInput,
  NInputNumber,
  NPopconfirm,
  NSpace,
  NTabPane,
  NTabs,
  useMessage,
} from 'naive-ui'
import { RefreshCw, Eraser } from 'lucide-vue-next'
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
const selected = ref<LogFile | null>(null)
const lines = ref<string[]>([])
const grep = ref('')
const lineCount = ref(300)
const loading = ref(false)
const dmesg = ref('')

const flat = computed(() => groups.value.flatMap((g) => g.files.map((f) => ({ group: g.name, file: f }))))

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

async function tail() {
  if (!selected.value) return
  loading.value = true
  try {
    const r = await logApi.tail(selected.value.path, lineCount.value, grep.value)
    lines.value = r.lines
  } catch (e) {
    lines.value = []
    message.error('读取日志失败：' + errorMessage(e))
  } finally {
    loading.value = false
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

onMounted(loadGroups)
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">日志</h1>
        <div class="ws-muted head-sub">面板日志、网站访问与错误日志、系统日志；仅允许访问受管的日志目录。</div>
      </div>
      <n-button secondary @click="loadGroups">
        <template #icon><RefreshCw :size="15" /></template>
        刷新列表
      </n-button>
    </div>

    <div class="log-layout">
      <n-card :bordered="true" size="small" class="log-side">
        <n-empty v-if="!groups.length" description="暂无日志文件" />
        <div v-for="g in groups" :key="g.name" class="group">
          <div class="group-name">{{ g.name }}</div>
          <div
            v-for="f in g.files"
            :key="f.path"
            class="file-item"
            :class="{ active: selected?.path === f.path }"
            @click="open(f)"
          >
            <span class="file-name">{{ f.name }}</span>
            <span class="ws-muted file-size">{{ formatBytes(f.size) }}</span>
          </div>
        </div>
      </n-card>

      <n-card :bordered="true" size="small" class="log-main">
        <n-tabs type="line">
          <n-tab-pane name="file" tab="日志内容">
            <n-alert v-if="!selected" type="info" :show-icon="true">请在左侧选择日志文件。</n-alert>
            <template v-else>
              <div class="ws-muted file-path">
                {{ selected.path }} · {{ formatBytes(selected.size) }} · {{ formatTime(selected.mtime) }}
              </div>
              <n-space style="margin: 8px 0">
                <n-input v-model:value="grep" placeholder="过滤关键词" clearable style="width: 220px" @keyup.enter="tail" />
                <n-input-number v-model:value="lineCount" :min="50" :max="5000" :step="50" style="width: 140px" />
                <n-button size="small" secondary :loading="loading" @click="tail">刷新</n-button>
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
              <pre class="log-box">{{ lines.join('\n') || '（无内容）' }}</pre>
            </template>
          </n-tab-pane>
          <n-tab-pane name="dmesg" tab="内核日志">
            <n-button size="small" secondary style="margin-bottom: 8px" @click="loadDmesg">加载 dmesg</n-button>
            <pre class="log-box">{{ dmesg || '点击「加载 dmesg」获取内核日志' }}</pre>
          </n-tab-pane>
          <n-tab-pane name="files" tab="全部文件">
            <div v-for="item in flat" :key="item.file.path" class="flat-row" @click="open(item.file)">
              <span>{{ item.group }} / {{ item.file.name }}</span>
              <span class="ws-muted">{{ formatBytes(item.file.size) }}</span>
            </div>
          </n-tab-pane>
        </n-tabs>
      </n-card>
    </div>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.log-layout {
  display: grid;
  grid-template-columns: 260px 1fr;
  gap: 12px;
  align-items: start;
}
@media (max-width: 900px) {
  .log-layout {
    grid-template-columns: 1fr;
  }
}
.log-side {
  max-height: 70vh;
  overflow: auto;
}
.group {
  margin-bottom: 10px;
}
.group-name {
  font-size: 12px;
  font-weight: 600;
  color: var(--ws-text-2);
  margin-bottom: 4px;
}
.file-item,
.flat-row {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  padding: 5px 8px;
  border-radius: 4px;
  cursor: pointer;
  font-size: 13px;
}
.file-item:hover,
.flat-row:hover {
  background: var(--ws-bg-2);
}
.file-item.active {
  background: var(--ws-bg-2);
  font-weight: 600;
}
.file-size {
  font-size: 12px;
}
.file-path {
  font-size: 12px;
}
.log-box {
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  padding: 10px;
  font-size: 12px;
  max-height: 62vh;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>

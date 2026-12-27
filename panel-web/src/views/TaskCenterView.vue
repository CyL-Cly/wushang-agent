<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { NButton, NEmpty, NIcon, NInput, NSpin, NSwitch, NTabs, NTabPane } from 'naive-ui'
import { ArrowDownToLine, RefreshCw, RotateCcw, Search } from 'lucide-vue-next'
import TaskCard from '../components/TaskCard.vue'
import { api } from '../api'
import { isTaskActive, isTaskSuccess, taskStateKey, useTaskStore } from '../stores/tasks'
import { useTaskLogPrefs } from '../composables/useTaskLogPrefs'
import { filterLogItems, toLogLineItems, type TaskLogLevelFilter } from '../utils/taskLogs'

interface StreamRow {
  taskId: string
  taskName: string
  text: string
  rawIndex: number
  level: 'error' | 'warn' | 'info'
}

interface CardExpose {
  jumpToLine: (rawIndex: number) => Promise<void>
  scrollToBottom: () => void
}

const store = useTaskStore()
const tab = ref<'all' | 'active' | 'success' | 'failed'>('all')
const keyword = ref('')

const { logKeyword: logQuery, logLevel, autoScroll: autoScrollBottom } = useTaskLogPrefs()

const sorted = computed(() => [...store.items].sort((a, b) => Number(b.created || 0) - Number(a.created || 0)))

function inTab(t: (typeof store.items)[number], k: typeof tab.value): boolean {
  if (k === 'all') return true
  if (k === 'active') return isTaskActive(t)
  if (k === 'success') return isTaskSuccess(t)
  return ['failed', 'cancelled', 'interrupted'].includes(taskStateKey(t))
}

const counts = computed(() => ({
  all: store.items.length,
  active: store.items.filter((t) => inTab(t, 'active')).length,
  success: store.items.filter((t) => inTab(t, 'success')).length,
  failed: store.items.filter((t) => inTab(t, 'failed')).length,
}))

const list = computed(() => {
  const q = keyword.value.trim().toLowerCase()
  return sorted.value.filter((t) => {
    if (!inTab(t, tab.value)) return false
    if (!q) return true
    return `${t.name || ''} ${t.kind || ''} ${t.id || ''} ${t.result || ''}`.toLowerCase().includes(q)
  })
})

// ---------------- 跨任务日志检索与快速定位 ----------------

const STREAM_PAGE = 300
const levelButtons: Array<{ key: TaskLogLevelFilter; label: string; title: string }> = [
  { key: 'all', label: '全部', title: '显示全部匹配日志' },
  { key: 'warn', label: '警告', title: '显示警告与错误级别日志' },
  { key: 'error', label: '错误', title: '仅显示错误级别日志' },
]

const streamActive = computed(() => logQuery.value.trim() !== '' || logLevel.value !== 'all')
const streamDisplayLimit = ref(STREAM_PAGE)
const logDocs = ref<Record<string, string>>({})
const logLoading = ref(false)
const streamBoxEl = ref<HTMLElement | null>(null)
const inflightIds = new Set<string>()
const cardRefs = new Map<string, CardExpose>()

const taskLogItemsMap = computed(() => {
  const out: Record<string, ReturnType<typeof toLogLineItems>> = {}
  for (const t of list.value) {
    const id = String(t.id)
    out[id] = toLogLineItems(logDocs.value[id] || '')
  }
  return out
})

const filteredStreamRows = computed<StreamRow[]>(() => {
  if (!streamActive.value) return []
  const rows: StreamRow[] = []
  for (const t of list.value) {
    const id = String(t.id)
    const matched = filterLogItems(taskLogItemsMap.value[id] || [], logQuery.value, logLevel.value)
    const taskName = t.name || `任务 ${id}`
    for (const item of matched) {
      rows.push({ taskId: id, taskName, text: item.text, rawIndex: item.rawIndex, level: item.level })
    }
  }
  // 时间近的报错/日志优先看尾部，与终端习惯一致按任务与原始行号顺序输出。
  return rows
})

const totalFilteredCount = computed(() => filteredStreamRows.value.length)
const displayedStreamRows = computed(() => filteredStreamRows.value.slice(0, streamDisplayLimit.value))
const loadedLogTaskCount = computed(() => list.value.filter((t) => logDocs.value[String(t.id)] !== undefined).length)

async function refreshInspectorLogs(force = false) {
  if (!streamActive.value) return
  const ids = list.value.map((t) => String(t.id)).filter((id) => !inflightIds.has(id) && (force || logDocs.value[id] === undefined))
  if (!ids.length) return
  for (const id of ids) inflightIds.add(id)
  logLoading.value = true
  await Promise.allSettled(
    ids.map(async (id) => {
      try {
        const detail = await api.task(id)
        logDocs.value = { ...logDocs.value, [id]: String(detail?.log || '') }
      } catch {
        // 单个任务详情获取失败时保留其他任务结果
      } finally {
        inflightIds.delete(id)
      }
    }),
  )
  logLoading.value = inflightIds.size > 0
  if (autoScrollBottom.value) {
    await nextTick()
    scrollStreamToBottom()
  }
}

function scrollStreamToBottom() {
  const el = streamBoxEl.value
  if (el) el.scrollTop = el.scrollHeight
}

function setAutoScroll(value: boolean) {
  autoScrollBottom.value = value
  if (value) {
    void nextTick(() => {
      scrollStreamToBottom()
      for (const card of cardRefs.values()) card.scrollToBottom()
    })
  }
}

function jumpStreamBottom() {
  if (!streamActive.value) {
    // 未开启日志检索时，将当前已展开的任务日志滚到底部。
    for (const card of cardRefs.values()) card.scrollToBottom()
    return
  }
  autoScrollBottom.value = true
  void nextTick(() => {
    scrollStreamToBottom()
    for (const card of cardRefs.values()) card.scrollToBottom()
  })
}

function clearLogFilter() {
  logQuery.value = ''
  logLevel.value = 'all'
}

function setCardRef(id: string, el: unknown) {
  if (el && typeof (el as CardExpose).jumpToLine === 'function') {
    cardRefs.set(id, el as CardExpose)
  } else {
    cardRefs.delete(id)
  }
}

async function jumpToTaskLog(row: StreamRow) {
  const target = cardRefs.get(row.taskId)
  if (!target) return
  await target.jumpToLine(row.rawIndex)
}

watch(streamActive, (on) => {
  streamDisplayLimit.value = STREAM_PAGE
  if (on) {
    void refreshInspectorLogs(false)
  } else {
    logDocs.value = {}
    logLoading.value = false
  }
})

watch(logQuery, () => {
  streamDisplayLimit.value = STREAM_PAGE
})

watch(
  () => list.value.map((t) => String(t.id)).join(','),
  () => {
    if (streamActive.value) void refreshInspectorLogs(false)
  },
)

watch(
  () => displayedStreamRows.value.length,
  () => {
    if (streamActive.value && autoScrollBottom.value) void nextTick(() => scrollStreamToBottom())
  },
)

function onManualRefresh() {
  void store.refresh()
  if (streamActive.value) void refreshInspectorLogs(true)
}

onMounted(() => {
  void store.refresh()
  window.addEventListener('ws:refresh', onManualRefresh)
})

onBeforeUnmount(() => {
  window.removeEventListener('ws:refresh', onManualRefresh)
  logQuery.value = ''
  logLevel.value = 'all'
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">后台任务</h1>
        <div class="ws-muted task-sub">在这里查看<router-link class="ws-link" to="/software">软件安装</router-link>、<router-link class="ws-link" to="/ssl/certificates">证书签发</router-link>和<router-link class="ws-link" to="/cron">计划任务</router-link>的进度。展开任务可查看实时日志。</div>
      </div>
      <div class="task-tools">
        <n-input v-model:value="keyword" placeholder="搜索任务名称、类型或编号" clearable size="small" style="width: 220px">
          <template #prefix><n-icon :component="Search" /></template>
        </n-input>
        <n-button size="small" secondary :loading="store.loading" @click="store.refresh()">
          <template #icon><n-icon :component="RefreshCw" /></template>刷新
        </n-button>
      </div>
    </div>

    <n-tabs v-model:value="tab" type="line" size="small">
      <n-tab-pane name="all" :tab="`全部 (${counts.all})`" />
      <n-tab-pane name="active" :tab="`进行中 (${counts.active})`" />
      <n-tab-pane name="success" :tab="`已完成 (${counts.success})`" />
      <n-tab-pane name="failed" :tab="`失败/取消 (${counts.failed})`" />
    </n-tabs>

    <section class="task-log-panel" aria-label="任务日志检索">
      <div class="task-log-panel-head">
        <div class="task-log-panel-title">
          <span class="task-log-title">日志检索与快速定位</span>
          <span class="ws-muted task-log-sub">支持跨任务全文关键词、级别过滤与一键跳转</span>
        </div>
        <div class="task-log-actions">
          <n-switch
            :value="autoScrollBottom"
            size="small"
            class="auto-scroll-switch"
            aria-label="自动吸底"
            @update:value="setAutoScroll"
          />
          <span class="auto-scroll-label" @click="setAutoScroll(!autoScrollBottom)">自动吸底</span>
          <n-button size="small" quaternary class="jump-bottom-btn" title="日志回到底部" @click="jumpStreamBottom">
            <template #icon><n-icon :component="ArrowDownToLine" /></template>日志到底部
          </n-button>
        </div>
      </div>

      <div class="task-log-controls">
        <n-input
          v-model:value="logQuery"
          size="small"
          clearable
          placeholder="搜索日志内容（跨任务即时搜索）"
          class="task-log-search"
          :input-props="{ 'aria-label': '搜索日志内容' }"
        >
          <template #prefix><n-icon :component="Search" :size="14" /></template>
        </n-input>
        <div class="log-level-group" role="group" aria-label="日志级别过滤">
          <button
            v-for="lv in levelButtons"
            :key="lv.key"
            type="button"
            class="log-level-btn"
            :class="{ active: logLevel === lv.key }"
            :data-level="lv.key"
            :title="lv.title"
            @click="logLevel = lv.key"
          >
            {{ lv.label }}
          </button>
        </div>
        <span v-if="streamActive" class="ws-muted log-match-count ws-num">
          显示 {{ displayedStreamRows.length }} / {{ totalFilteredCount }} 行匹配日志
        </span>
      </div>

      <div v-if="!streamActive" class="task-log-idle-hint ws-muted">
        输入日志关键词，或点击「警告」「错误」即可跨 {{ list.length }} 个任务检索完整日志（按需加载，不打扰实时轮询）。
      </div>

      <div v-else class="task-log-results">
        <div class="task-log-results-bar">
          <span class="ws-muted" style="font-size: 12px">
            已加载 {{ loadedLogTaskCount }} / {{ list.length }} 个任务的日志<template v-if="logLoading">，加载中…</template>
          </span>
          <div class="task-log-results-btns">
            <n-button size="tiny" quaternary class="refresh-stream-btn" :loading="logLoading" @click="refreshInspectorLogs(true)">
              <template #icon><n-icon :component="RefreshCw" :size="12" /></template>刷新日志
            </n-button>
            <n-button size="tiny" quaternary class="clear-log-filter-btn" @click="clearLogFilter">
              <template #icon><n-icon :component="RotateCcw" :size="12" /></template>清空日志筛选
            </n-button>
          </div>
        </div>
        <div ref="streamBoxEl" class="task-log-stream" role="log" aria-label="跨任务匹配日志">
          <div
            v-for="row in displayedStreamRows"
            :key="`${row.taskId}:${row.rawIndex}`"
            class="log-stream-row"
            :class="`lv-${row.level}`"
            :data-task-id="row.taskId"
            :data-level="row.level"
            :data-line-index="row.rawIndex"
            title="点击展开对应任务并定位到这一行"
            @click="jumpToTaskLog(row)"
          >
            <span class="log-row-task">#{{ row.taskId }} {{ row.taskName }}</span>
            <span class="log-row-level">{{ row.level === 'error' ? '错误' : row.level === 'warn' ? '警告' : '信息' }}</span>
            <span class="log-row-line">L{{ row.rawIndex + 1 }}</span>
            <span class="log-row-text">{{ row.text }}</span>
          </div>
          <div v-if="!displayedStreamRows.length && !logLoading" class="ws-muted stream-empty">没有匹配的日志行</div>
        </div>
        <div v-if="totalFilteredCount > displayedStreamRows.length" class="stream-more-row">
          <n-button size="tiny" secondary class="stream-more-btn" @click="streamDisplayLimit += STREAM_PAGE">
            加载更多匹配行（剩余 {{ totalFilteredCount - displayedStreamRows.length }} 行）
          </n-button>
        </div>
      </div>
    </section>

    <n-spin :show="store.loading && store.items.length === 0">
      <n-empty v-if="list.length === 0" description="暂无符合条件的任务" style="padding: 48px 0" />
      <task-card
        v-for="t in list"
        :key="t.id"
        :ref="(el) => setCardRef(String(t.id), el)"
        :task="t"
        @changed="store.refresh()"
      />
    </n-spin>
  </div>
</template>

<style scoped>
.task-sub {
  font-size: 12px;
  margin-top: 4px;
}
.task-tools {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}
.task-log-panel {
  margin: 10px 0 12px;
  padding: 12px;
  border: 1px solid var(--ws-border);
  border-radius: 8px;
  background: var(--ws-bg-card);
}
.task-log-panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}
.task-log-panel-title {
  display: flex;
  align-items: baseline;
  gap: 10px;
  flex-wrap: wrap;
}
.task-log-title {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--ws-text);
}
.task-log-sub {
  font-size: 12px;
}
.task-log-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.auto-scroll-label {
  font-size: 12.5px;
  color: var(--ws-text-2);
  cursor: pointer;
  user-select: none;
  margin-right: 4px;
}
.task-log-controls {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.task-log-search {
  width: min(360px, 100%);
  flex: none;
}
.log-level-group {
  display: inline-flex;
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  overflow: hidden;
  background: var(--ws-bg-soft);
}
.log-level-btn {
  border: none;
  background: transparent;
  color: var(--ws-text-2);
  font-size: 12.5px;
  padding: 4px 14px;
  cursor: pointer;
  transition: background 0.12s, color 0.12s;
}
.log-level-btn + .log-level-btn {
  border-left: 1px solid var(--ws-border);
}
.log-level-btn.active {
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  font-weight: 600;
}
.log-match-count {
  font-size: 12px;
}
.task-log-idle-hint {
  margin-top: 10px;
  font-size: 12px;
}
.task-log-results {
  margin-top: 10px;
}
.task-log-results-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 6px;
}
.task-log-results-btns {
  display: flex;
  align-items: center;
  gap: 4px;
}
.task-log-stream {
  max-height: 300px;
  overflow: auto;
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  background: var(--ws-bg-soft);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
}
.log-stream-row {
  display: flex;
  align-items: baseline;
  gap: 8px;
  padding: 4px 10px;
  cursor: pointer;
  border-left: 3px solid transparent;
  border-bottom: 1px solid rgba(148, 163, 184, 0.08);
}
.log-stream-row:hover {
  background: rgba(37, 99, 235, 0.08);
}
.log-stream-row.lv-warn {
  border-left-color: #f59e0b;
  background: rgba(245, 158, 11, 0.06);
}
.log-stream-row.lv-error {
  border-left-color: #ef4444;
  background: rgba(239, 68, 68, 0.07);
}
.log-row-task {
  flex: none;
  max-width: 200px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--ws-text-2);
  font-family: -apple-system, BlinkMacSystemFont, 'PingFang SC', 'Microsoft YaHei', sans-serif;
  font-size: 11.5px;
}
.log-row-level {
  flex: none;
  font-size: 11px;
  padding: 0 5px;
  border-radius: 4px;
  background: rgba(148, 163, 184, 0.16);
  color: var(--ws-text-2);
}
.lv-warn .log-row-level {
  background: rgba(245, 158, 11, 0.18);
  color: #b45309;
}
.lv-error .log-row-level {
  background: rgba(239, 68, 68, 0.18);
  color: #dc2626;
}
.log-row-line {
  flex: none;
  color: var(--ws-text-2);
  opacity: 0.65;
  font-size: 11px;
}
.log-row-text {
  min-width: 0;
  white-space: pre-wrap;
  word-break: break-all;
  color: var(--ws-text);
}
.lv-error .log-row-text {
  color: #dc2626;
}
.stream-empty {
  padding: 18px;
  text-align: center;
  font-family: -apple-system, BlinkMacSystemFont, 'PingFang SC', 'Microsoft YaHei', sans-serif;
}
.stream-more-row {
  margin-top: 8px;
  display: flex;
  justify-content: center;
}
</style>

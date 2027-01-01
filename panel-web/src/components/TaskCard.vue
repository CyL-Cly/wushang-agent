<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { NButton, NIcon, NInput, NProgress, NSpin, NSwitch, NTag, useMessage } from 'naive-ui'
import { ArrowDownToLine, ChevronDown, ChevronRight, CircleAlert, Copy, Pause, Play, RotateCcw, X } from 'lucide-vue-next'
import { api, type TaskDetail, type TaskItem } from '../api'
import { errorMessage, formatTime } from '../api/client'
import { isTaskActive, isTaskSuccess, taskStateKey, taskStateLabel, taskStateType, useTaskStore } from '../stores/tasks'
import { useTaskLogPrefs } from '../composables/useTaskLogPrefs'
import { runDuration, taskRuns } from '../utils/taskCenter'
import { filterLogItems, highlightSegments, logWindow, nextErrorLine, toLogLineItems, type TaskLogLevelFilter } from '../utils/taskLogs'

const props = defineProps<{
  task: TaskItem
  defaultOpen?: boolean
  focusSeq?: number
}>()

const { logKeyword: globalLogKeyword, logLevel: globalLogLevel, autoScroll } = useTaskLogPrefs()
const tasks = useTaskStore()
const card = ref<HTMLElement | null>(null)
const destination = computed(() => {
  const { kind, lock_key } = props.task
  switch (kind) {
    case 'install':
    case 'uninstall': {
      if (lock_key === 'software:docker' && succeeded.value) return { to: '/docker', label: '管理 Docker' }
      const app = typeof lock_key === 'string' && lock_key.startsWith('software:') ? lock_key.slice(9) : ''
      return { to: app === 'tool' ? '/software?tab=tools' : { path: '/software', query: { app: app || undefined } }, label: '软件商店' }
    }
    case 'compile': {
      const server = lock_key === 'software:nginx' ? 'nginx' : lock_key === 'software:openresty' ? 'openresty' : undefined
      return { to: { path: '/sites/webserver', query: { server } }, label: 'Web 服务器' }
    }
    case 'docker': return { to: '/docker', label: 'Docker' }
    case 'cron': return { to: '/cron', label: '计划任务' }
    case 'dns-sync': return { to: '/domains/zones', label: '域名列表' }
    case 'ssl-issue': return { to: '/ssl/certificates', label: '证书列表' }
  }
})
const emit = defineEmits<{ (e: 'changed'): void }>()
const message = useMessage()

// 展开中的进行中任务每秒拉取一次详情，日志随输出实时增长。
const DETAIL_POLL_MS = 1000
// 任务刚结束时稍等片刻再取最终日志，确保结束提示行已经写入。
const FINAL_REFRESH_DELAY_MS = 200
const MAX_RENDERED_LOG_LINES = 2000

const expanded = ref(!!props.defaultOpen)
const detail = ref<TaskDetail | null>(null)
const loadingDetail = ref(false)
const busy = ref('')
const followLog = ref(true)
const logPre = ref<HTMLElement | null>(null)

const localLogKeyword = ref('')
const localLevel = ref<TaskLogLevelFilter>('all')
const highlightRawIndex = ref<number | null>(null)

const levelButtons: Array<{ key: TaskLogLevelFilter; label: string; title: string }> = [
  { key: 'all', label: '全部', title: '显示全部日志行' },
  { key: 'warn', label: '警告', title: '显示警告与错误日志' },
  { key: 'error', label: '错误', title: '仅显示错误日志' },
]

let detailTimer: number | null = null
let detailBusy = false
let detailSeq = 0

// 展开时使用详情接口里更新的状态与进度，收起时退回列表数据。
const current = computed<TaskItem>(() => (expanded.value && detail.value ? detail.value : props.task))
const state = computed(() => taskStateKey(current.value))
const label = computed(() => taskStateLabel(current.value))
const tagType = computed(() => taskStateType(current.value))
const progress = computed(() => Math.max(0, Math.min(100, Number(current.value.progress || 0))))
const active = computed(() => isTaskActive(current.value))
const succeeded = computed(() => isTaskSuccess(current.value))
const logText = computed(() => detail.value?.log || '')
const resultText = computed(() => detail.value?.result || '')
const children = computed(() => detail.value?.children || [])
const liveLogging = computed(() => expanded.value && active.value)
const duration = computed(() => runDuration(current.value, Date.now() / 1000))
const runs = computed(() => {
  const now = Date.now() / 1000
  return taskRuns(detail.value).map((run) => ({ ...run, duration: runDuration(run, now) }))
})

const allLogItems = computed(() => toLogLineItems(logText.value))
const globalFilteredLogItems = computed(() =>
  filterLogItems(allLogItems.value, globalLogKeyword.value, globalLogLevel.value),
)
const filteredLogItems = computed(() =>
  filterLogItems(globalFilteredLogItems.value, localLogKeyword.value, localLevel.value),
)
const errorLines = computed(() => filteredLogItems.value.filter((line) => line.level === 'error'))
const errorPosition = computed(() => errorLines.value.findIndex((line) => line.rawIndex === highlightRawIndex.value) + 1)
const visibleLogItems = computed(() => logWindow(filteredLogItems.value, MAX_RENDERED_LOG_LINES, highlightRawIndex.value))
const highlightKeyword = computed(() => localLogKeyword.value.trim() || globalLogKeyword.value.trim())
const isFilteringLog = computed(
  () =>
    !!localLogKeyword.value.trim() ||
    localLevel.value !== 'all' ||
    !!globalLogKeyword.value.trim() ||
    globalLogLevel.value !== 'all',
)

function lineSegments(text: string) {
  return highlightSegments(text, highlightKeyword.value)
}

const canCancel = computed(() => ['pending', 'running', 'retry_wait', 'paused'].includes(state.value))
const canPause = computed(() => ['pending', 'running'].includes(state.value))
const canResume = computed(() => state.value === 'paused')
const canRetry = computed(() => ['failed', 'cancelled', 'interrupted'].includes(state.value))

async function loadDetail(showError = true) {
  const id = props.task.id
  if (detailBusy) return
  detailBusy = true
  const seq = ++detailSeq
  if (!detail.value) loadingDetail.value = true
  try {
    const data = await api.task(id)
    if (props.task.id === id && seq === detailSeq) detail.value = data
  } catch (e) {
    if (showError) message.error('获取任务详情失败：' + errorMessage(e))
  } finally {
    detailBusy = false
    loadingDetail.value = false
  }
}

function shouldPoll(): boolean {
  return expanded.value && (isTaskActive(props.task) || active.value)
}

function stopPolling() {
  if (detailTimer !== null) {
    window.clearTimeout(detailTimer)
    detailTimer = null
  }
}

function schedulePoll() {
  stopPolling()
  if (!shouldPoll()) return
  detailTimer = window.setTimeout(async () => {
    detailTimer = null
    if (!shouldPoll()) return
    if (!document.hidden) await loadDetail(false)
    if (shouldPoll()) schedulePoll()
  }, DETAIL_POLL_MS)
}

function scheduleFinalRefresh() {
  stopPolling()
  detailTimer = window.setTimeout(() => {
    detailTimer = null
    if (detailBusy) {
      scheduleFinalRefresh()
      return
    }
    void loadDetail(false)
  }, FINAL_REFRESH_DELAY_MS)
}

function toggle() {
  expanded.value = !expanded.value
}

async function act(action: 'cancel' | 'retry' | 'pause' | 'resume') {
  if (busy.value) return
  busy.value = action
  try {
    await api.taskAction(props.task.id, action)
    const names: Record<string, string> = { cancel: '已请求取消', retry: '已重新排队', pause: '已暂停', resume: '已恢复' }
    message.success(names[action])
    emit('changed')
    if (expanded.value) await loadDetail()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  } finally {
    busy.value = ''
  }
}

async function copyLog(errorsOnly = false) {
  const items = errorsOnly ? errorLines.value : filteredLogItems.value
  if (!items.length) return
  try {
    await navigator.clipboard.writeText(errorsOnly || isFilteringLog.value ? items.map((l) => l.text).join('\n') : logText.value)
    message.success(errorsOnly ? `已复制 ${items.length} 行错误日志` : '日志已复制')
  } catch {
    message.warning('复制失败，请手动选择复制')
  }
}

function scrollToBottomNow() {
  highlightRawIndex.value = null
  followLog.value = true
  void nextTick(() => {
    const el = logPre.value
    if (el) el.scrollTop = el.scrollHeight
  })
}

function onAutoScrollToggle(value: boolean) {
  autoScroll.value = value
  followLog.value = value
  if (value) scrollToBottomNow()
}

function onLogScroll() {
  const el = logPre.value
  if (!el) return
  followLog.value = highlightRawIndex.value === null && el.scrollHeight - el.scrollTop - el.clientHeight <= 24
}

function scrollToRawLine(rawIndex: number) {
  const el = logPre.value
  if (!el) return
  const target = el.querySelector<HTMLElement>(`.task-log-line[data-line-index="${rawIndex}"]`)
  if (!target) return
  const top = target.getBoundingClientRect().top - el.getBoundingClientRect().top + el.scrollTop - (el.clientHeight - target.offsetHeight) / 2
  el.scrollTop = Math.max(0, top)
  el.scrollIntoView({ block: 'nearest' })
}

// 已缓存的日志可能还没有目标行，等详情刷新并渲染出该行后再滚动一次。
const renderedTarget = computed(() => {
  const index = highlightRawIndex.value
  return index !== null && visibleLogItems.value.some((line) => line.rawIndex === index) ? index : null
})
watch(renderedTarget, (index) => {
  if (index !== null) scrollToRawLine(index)
}, { flush: 'post' })

function locateLine(rawIndex: number) {
  followLog.value = false
  if (renderedTarget.value === rawIndex) scrollToRawLine(rawIndex)
  else highlightRawIndex.value = rawIndex
}

function jumpToError() {
  const next = nextErrorLine(errorLines.value, highlightRawIndex.value)
  if (next) locateLine(next.rawIndex)
}

async function jumpToLine(rawIndex: number) {
  if (expanded.value && !allLogItems.value[rawIndex]) void loadDetail()
  expanded.value = true
  localLogKeyword.value = ''
  localLevel.value = 'all'
  locateLine(rawIndex)
  await nextTick()
}

defineExpose({
  jumpToLine,
  scrollToBottom: scrollToBottomNow,
})

watch([localLogKeyword, localLevel, globalLogKeyword, globalLogLevel], () => {
  highlightRawIndex.value = null
  followLog.value = autoScroll.value
}, { flush: 'sync' })

watch(
  () => props.task.id,
  () => {
    stopPolling()
    detailSeq++
    detail.value = null
    highlightRawIndex.value = null
    followLog.value = autoScroll.value
    localLogKeyword.value = ''
    localLevel.value = 'all'
    if (expanded.value) {
      void loadDetail()
      schedulePoll()
    }
  },
)

watch(expanded, (open) => {
  if (open) {
    followLog.value = autoScroll.value
    void loadDetail()
    schedulePoll()
  } else {
    highlightRawIndex.value = null
    stopPolling()
  }
})

watch(autoScroll, (on) => {
  if (on) scrollToBottomNow()
})

// 仅监听状态值本身（列表每次刷新都会传入新对象，不能直接 watch 对象/数组）。
const stateSig = computed(() => `${props.task.state ?? ''}:${props.task.status ?? ''}`)
watch(stateSig, () => {
  if (!expanded.value) return
  if (isTaskActive(props.task)) {
    schedulePoll()
  } else {
    // 任务从进行中变为结束：补一次最终详情（完整日志与结果），再停止轮询。
    scheduleFinalRefresh()
  }
})

// 新日志到达时保持贴底；用户手动上翻查看历史后不再强行拉回底部。
watch(
  () => [expanded.value, logText.value] as const,
  async (curr, prev) => {
    const open = curr[0]
    const text = curr[1]
    if (!open) return
    const wasOpen = prev ? prev[0] : false
    const prevText = prev ? prev[1] : ''
    if (wasOpen && text === prevText) return
    await nextTick()
    const el = logPre.value
    if (!el) return
    if (highlightRawIndex.value !== null) return
    if (!wasOpen) followLog.value = autoScroll.value
    if (autoScroll.value && followLog.value) el.scrollTop = el.scrollHeight
  },
)

function focusCard() {
  if (!props.focusSeq) return
  expanded.value = true
  void nextTick(() => card.value?.scrollIntoView({ block: 'nearest' }))
}
watch(() => props.focusSeq, focusCard)

onMounted(() => {
  focusCard()
  if (expanded.value) {
    followLog.value = autoScroll.value
    void loadDetail()
    schedulePoll()
  }
})

onBeforeUnmount(stopPolling)
</script>

<template>
  <div ref="card" class="task-card" :class="{ active }" :data-task-id="String(task.id)">
    <div class="task-row" @click="toggle">
      <n-icon :component="expanded ? ChevronDown : ChevronRight" :size="16" class="ws-muted task-caret" />
      <div class="task-main">
        <div class="task-title">
          <span class="task-name">{{ task.name || '任务 ' + task.id }}</span>
          <n-tag size="small" :type="tagType" :bordered="false">{{ label }}</n-tag>
          <span v-if="task.kind" class="task-kind ws-muted">{{ task.kind }}</span>
        </div>
        <div class="task-meta ws-muted">
          <span>#{{ task.id }}</span>
          <router-link v-if="destination" class="ws-link" :to="destination.to" @click.stop="tasks.closeTaskCenter()">{{ destination.label }}</router-link>
          <span v-if="task.created">创建 {{ formatTime(task.created) }}</span>
          <span v-if="task.attempts">尝试 {{ task.attempts }}<template v-if="task.max_attempts">/{{ task.max_attempts }}</template></span>
        </div>
        <n-progress v-if="active || progress > 0" type="line" :percentage="progress" :height="6" :show-indicator="active" :status="state === 'failed' || state === 'interrupted' ? 'error' : succeeded ? 'success' : 'default'" :processing="false" />
      </div>
      <div class="task-actions" @click.stop>
        <n-button v-if="canPause" size="tiny" secondary :loading="busy === 'pause'" @click="act('pause')">
          <template #icon><n-icon :component="Pause" /></template>暂停
        </n-button>
        <n-button v-if="canResume" size="tiny" secondary :loading="busy === 'resume'" @click="act('resume')">
          <template #icon><n-icon :component="Play" /></template>继续
        </n-button>
        <n-button v-if="canRetry" size="tiny" secondary :loading="busy === 'retry'" @click="act('retry')">
          <template #icon><n-icon :component="RotateCcw" /></template>重试
        </n-button>
        <n-button v-if="canCancel" size="tiny" secondary type="error" :loading="busy === 'cancel'" @click="act('cancel')">
          <template #icon><n-icon :component="X" /></template>取消
        </n-button>
      </div>
    </div>

    <div v-if="expanded" class="task-detail">
      <n-spin :show="loadingDetail && !detail">
        <div class="task-detail-grid">
          <div><span class="ws-muted">开始：</span>{{ formatTime(current.started) }}</div>
          <div><span class="ws-muted">结束：</span>{{ formatTime(current.finished) }}</div>
          <div v-if="duration !== '—'" class="ws-num"><span class="ws-muted">耗时：</span>{{ duration }}</div>
          <n-tag v-if="current.exit_code != null" size="tiny" :type="current.exit_code === 0 ? 'success' : 'error'" :bordered="false">
            退出码 {{ current.exit_code }}
          </n-tag>
          <div v-if="current.retry_at && state === 'retry_wait'"><span class="ws-muted">下次重试：</span>{{ formatTime(current.retry_at) }}</div>
        </div>
        <div v-if="runs.length" class="task-block">
          <div class="task-block-title ws-muted">执行记录（{{ runs.length }}）</div>
          <ol class="task-runs">
            <li v-for="run in runs" :key="run.attempt" class="task-run">
              <span class="ws-num">第 {{ run.attempt }} 次</span>
              <n-tag v-if="run.state || run.status != null || run.state_label" :type="taskStateType(run)" size="tiny" :bordered="false">
                {{ taskStateLabel(run) }}
              </n-tag>
              <span class="ws-muted ws-num" :title="`${formatTime(run.started)} → ${formatTime(run.finished)}`">耗时 {{ run.duration }}</span>
              <n-tag v-if="run.exit_code != null" size="tiny" :type="run.exit_code === 0 ? 'success' : 'error'" :bordered="false">
                退出码 {{ run.exit_code }}
              </n-tag>
            </li>
          </ol>
        </div>
        <div v-if="resultText" class="task-block">
          <div class="task-block-title ws-muted">结果</div>
          <pre class="task-pre">{{ resultText }}</pre>
        </div>
        <div class="task-block">
          <div class="task-block-title ws-muted task-block-head">
            <span>日志</span>
            <span v-if="liveLogging" class="task-live"><i class="task-live-dot" />实时刷新中</span>
            <span v-if="allLogItems.length" class="card-log-count ws-num">{{ visibleLogItems.length }}<template v-if="visibleLogItems.length !== allLogItems.length"> / {{ allLogItems.length }}</template> 行</span>
            <div v-if="allLogItems.length" class="log-quick-actions">
              <n-button
                size="tiny" secondary type="error" class="jump-error-btn"
                :disabled="!errorLines.length" aria-label="跳至错误" title="依次定位当前筛选中的错误行" @click="jumpToError"
              >
                <template #icon><n-icon :component="CircleAlert" :size="12" /></template>
                跳至错误 <span class="ws-num error-count"><template v-if="errorPosition">{{ errorPosition }}/</template>{{ errorLines.length }}</span>
              </n-button>
              <n-button size="tiny" quaternary class="copy-errors-btn" :disabled="!errorLines.length" @click="copyLog(true)">
                <template #icon><n-icon :component="Copy" :size="12" /></template>复制错误行
              </n-button>
              <n-button size="tiny" quaternary :disabled="!filteredLogItems.length" @click="copyLog()">
                <template #icon><n-icon :component="Copy" :size="12" /></template>复制
              </n-button>
            </div>
          </div>
          <div class="task-log-toolbar">
            <n-input
              v-model:value="localLogKeyword"
              size="tiny"
              clearable
              placeholder="过滤当前任务日志"
              class="card-log-search"
            />
            <div class="card-level-btns" role="group" aria-label="当前任务日志级别">
              <button
                v-for="lv in levelButtons"
                :key="lv.key"
                type="button"
                class="card-level-btn"
                :class="{ active: localLevel === lv.key }"
                :aria-pressed="localLevel === lv.key"
                :data-level="lv.key"
                :title="lv.title"
                @click="localLevel = lv.key"
              >
                {{ lv.label }}
              </button>
            </div>
            <span class="card-auto-scroll-wrap">
              <n-switch
                :value="autoScroll"
                size="small"
                class="card-auto-scroll-switch"
                aria-label="自动吸底"
                @update:value="onAutoScrollToggle"
              />
              <span class="auto-scroll-txt" @click="onAutoScrollToggle(!autoScroll)">自动吸底</span>
            </span>
            <n-button size="tiny" quaternary class="card-jump-bottom" title="滚动到日志底部并继续跟随" @click="onAutoScrollToggle(true)">
              <template #icon><n-icon :component="ArrowDownToLine" :size="12" /></template>回到底部
            </n-button>
          </div>
          <div
            v-if="visibleLogItems.length"
            ref="logPre"
            class="task-pre task-log-pre"
            role="log"
            @scroll.passive="onLogScroll"
          ><div
            v-for="line in visibleLogItems"
            :key="line.rawIndex"
            class="task-log-line"
            :class="[`lv-${line.level}`, { 'is-jump-target': highlightRawIndex === line.rawIndex }]"
            :data-line-index="line.rawIndex"
            :data-level="line.level"
            :data-ln="line.rawIndex + 1"
          ><template v-for="(seg, si) in lineSegments(line.text)" :key="si"><mark v-if="seg.hit" class="log-hl">{{ seg.text }}</mark><template v-else>{{ seg.text }}</template></template></div></div>
          <div v-else-if="!loadingDetail" class="ws-muted task-empty task-log-empty">
            {{ allLogItems.length ? '没有匹配的日志行' : '暂无日志输出' }}
            <n-button
              v-if="allLogItems.length && (localLogKeyword || localLevel !== 'all')"
              size="tiny" text type="primary" @click="localLogKeyword = ''; localLevel = 'all'"
            >清空当前筛选</n-button>
            <span v-else-if="allLogItems.length">请调整跨任务日志筛选</span>
          </div>
        </div>
        <div v-if="children.length" class="task-block">
          <div class="task-block-title ws-muted">子任务（{{ children.length }}）</div>
          <div v-for="c in children" :key="c.id" class="task-child">
            <n-tag size="small" :type="taskStateType(c)" :bordered="false">{{ taskStateLabel(c) }}</n-tag>
            <span>{{ c.name || c.id }}</span>
            <span class="ws-muted">{{ c.progress || 0 }}%</span>
          </div>
        </div>
      </n-spin>
    </div>
  </div>
</template>

<style scoped>
.task-card {
  border: 1px solid var(--ws-border);
  border-radius: 8px;
  background: var(--ws-bg-card);
  margin-bottom: 10px;
  overflow: hidden;
}
.task-card.active {
  border-color: var(--ws-primary);
}
.task-row {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 12px;
  cursor: pointer;
}
.task-caret {
  margin-top: 3px;
  flex: none;
}
.task-main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.task-title {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.task-name {
  font-weight: 500;
  word-break: break-all;
}
.task-kind {
  font-size: 12px;
}
.task-meta {
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
  font-size: 12px;
}
.task-actions {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  justify-content: flex-end;
}
.task-detail {
  border-top: 1px solid var(--ws-border);
  padding: 12px;
  background: var(--ws-bg-soft);
}
.task-detail-grid {
  display: flex;
  align-items: center;
  gap: 6px 16px;
  flex-wrap: wrap;
  font-size: 12px;
  margin-bottom: 8px;
}
.task-runs {
  list-style: none;
  margin: 0;
  padding: 0;
  max-height: 144px;
  overflow: auto;
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  background: var(--ws-bg-card);
}
.task-run {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 12px;
  padding: 6px 10px;
  font-size: 12px;
}
.task-run + .task-run {
  border-top: 1px solid var(--ws-border);
}
.task-block {
  margin-top: 8px;
}
.task-block-title {
  font-size: 12px;
  margin-bottom: 4px;
}
.task-block-head {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.card-log-count {
  font-size: 11.5px;
}
.log-quick-actions {
  display: flex;
  gap: 4px;
  flex-wrap: wrap;
  margin-left: auto;
}
.error-count {
  margin-left: 4px;
}
.task-log-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 6px;
}
.card-log-search {
  width: 170px;
  flex: none;
}
.card-level-btns {
  display: inline-flex;
  border: 1px solid var(--ws-border);
  border-radius: 5px;
  overflow: hidden;
  background: var(--ws-bg-card);
}
.card-level-btn {
  border: none;
  background: transparent;
  color: var(--ws-text-2);
  font-size: 11.5px;
  line-height: 22px;
  padding: 0 8px;
  cursor: pointer;
}
.card-level-btn + .card-level-btn {
  border-left: 1px solid var(--ws-border);
}
.card-level-btn.active {
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  font-weight: 600;
}
.card-auto-scroll-wrap {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12px;
  color: var(--ws-text-2);
}
.auto-scroll-txt {
  cursor: pointer;
  user-select: none;
}
.task-live {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: #16a34a;
}
.task-live-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #22c55e;
  animation: task-live-pulse 1.2s ease-in-out infinite;
}
@keyframes task-live-pulse {
  0%,
  100% {
    opacity: 1;
  }
  50% {
    opacity: 0.25;
  }
}
.task-pre {
  margin: 0;
  padding: 10px;
  max-height: 260px;
  overflow: auto;
  font-size: 12px;
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-all;
  background: var(--ws-bg-card);
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.task-log-pre {
  white-space: pre;
  word-break: normal;
  overflow-wrap: normal;
}
.task-log-line {
  min-height: 18px;
  padding: 0 4px 0 0;
  border-left: 2px solid transparent;
  border-radius: 2px;
}
.task-log-line::before {
  content: attr(data-ln) "  ";
  display: inline-block;
  min-width: 34px;
  margin-right: 8px;
  text-align: right;
  color: var(--ws-text-2);
  opacity: 0.55;
  font-size: 11px;
  user-select: none;
}
.task-log-line.lv-warn {
  border-left-color: #f59e0b;
  background: rgba(245, 158, 11, 0.06);
  color: #b45309;
}
.task-log-line.lv-error {
  border-left-color: #ef4444;
  background: rgba(239, 68, 68, 0.08);
  color: #dc2626;
}
.task-log-line.is-jump-target {
  background: rgba(37, 99, 235, 0.18);
  outline: 1px solid rgba(37, 99, 235, 0.45);
}
:global(html[data-theme='dark'] .task-log-line.lv-warn) {
  color: #fbbf24;
}
:global(html[data-theme='dark'] .task-log-line.lv-error) {
  color: #f87171;
}
.log-hl {
  background: rgba(250, 204, 21, 0.45);
  color: inherit;
  border-radius: 2px;
  padding: 0;
}
.task-empty {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 10px;
  font-size: 12px;
}
.task-child {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 0;
  font-size: 12px;
}
</style>

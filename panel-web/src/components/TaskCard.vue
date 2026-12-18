<script setup lang="ts">
import { computed, ref } from 'vue'
import { NButton, NIcon, NProgress, NSpin, NTag, useMessage } from 'naive-ui'
import { ChevronDown, ChevronRight, Pause, Play, RotateCcw, X } from 'lucide-vue-next'
import { api, type TaskDetail, type TaskItem } from '../api'
import { errorMessage, formatTime } from '../api/client'
import { isTaskActive, isTaskSuccess, taskStateKey, taskStateLabel, taskStateType } from '../stores/tasks'

const props = defineProps<{ task: TaskItem; defaultOpen?: boolean }>()
const emit = defineEmits<{ (e: 'changed'): void }>()
const message = useMessage()

const expanded = ref(!!props.defaultOpen)
const detail = ref<TaskDetail | null>(null)
const loadingDetail = ref(false)
const busy = ref('')

const state = computed(() => taskStateKey(props.task))
const label = computed(() => taskStateLabel(props.task))
const tagType = computed(() => taskStateType(props.task))
const progress = computed(() => Math.max(0, Math.min(100, Number(props.task.progress || 0))))
const active = computed(() => isTaskActive(props.task))
const succeeded = computed(() => isTaskSuccess(props.task))
const logText = computed(() => detail.value?.log || '')
const resultText = computed(() => detail.value?.result || '')
const children = computed(() => detail.value?.children || [])

const canCancel = computed(() => ['pending', 'running', 'retry_wait', 'paused'].includes(state.value))
const canPause = computed(() => ['pending', 'running'].includes(state.value))
const canResume = computed(() => state.value === 'paused')
const canRetry = computed(() => ['failed', 'cancelled', 'interrupted'].includes(state.value))

async function loadDetail() {
  if (loadingDetail.value) return
  loadingDetail.value = true
  try {
    detail.value = await api.task(props.task.id)
  } catch (e) {
    message.error('获取任务详情失败：' + errorMessage(e))
  } finally {
    loadingDetail.value = false
  }
}

async function toggle() {
  expanded.value = !expanded.value
  if (expanded.value) await loadDetail()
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
</script>

<template>
  <div class="task-card" :class="{ active }">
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
      <n-spin :show="loadingDetail">
        <div class="task-detail-grid">
          <div><span class="ws-muted">开始：</span>{{ formatTime(task.started) }}</div>
          <div><span class="ws-muted">结束：</span>{{ formatTime(task.finished) }}</div>
          <div v-if="task.retry_at && state === 'retry_wait'"><span class="ws-muted">下次重试：</span>{{ formatTime(task.retry_at) }}</div>
        </div>
        <div v-if="resultText" class="task-block">
          <div class="task-block-title ws-muted">结果</div>
          <pre class="task-pre">{{ resultText }}</pre>
        </div>
        <div class="task-block">
          <div class="task-block-title ws-muted">日志</div>
          <pre v-if="logText" class="task-pre">{{ logText }}</pre>
          <div v-else class="ws-muted task-empty">暂无日志输出</div>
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
  border-color: rgba(37, 99, 235, 0.45);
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
  gap: 18px;
  flex-wrap: wrap;
  font-size: 12px;
  margin-bottom: 8px;
}
.task-block {
  margin-top: 8px;
}
.task-block-title {
  font-size: 12px;
  margin-bottom: 4px;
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
.task-empty {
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
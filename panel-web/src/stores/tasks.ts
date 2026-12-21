import { defineStore } from 'pinia'
import { api, type TaskItem } from '../api'
import { errorMessage } from '../api/client'

interface TaskState {
  items: TaskItem[]
  newSuccesses: TaskItem[]
  loading: boolean
  error: string
  loadedAt: number
  timer: number | null
  drawerOpen: boolean
  focusTaskId: string
  focusSeq: number
}

// 递增的请求序号：强制刷新时若旧轮询尚未返回，丢弃旧结果，避免覆盖刚创建的任务。
let refreshSeq = 0
let pollingActive = false
let fastIntervalMs = 4000
const IDLE_INTERVAL_MS = 15000
let visibilityListener: (() => void) | null = null

// Only these states are really still in progress. Everything else
// (success / failed / cancelled / interrupted, see src/panel/tasks/tasks.cpp
// kStateNames) is terminal and must not keep the task-center badge lit.
const ACTIVE = new Set(['pending', 'running', 'retry_wait', 'paused'])

// Legacy numeric status kept by the server for old rows: 0 running, 1 success,
// 2 failed, 3 cancelled.
const LEGACY_STATUS: Record<string, string> = {
  '0': 'running',
  '1': 'success',
  '2': 'failed',
  '3': 'cancelled',
}

// Normalised state name of a task, falling back to the legacy numeric status.
export function taskStateKey(t: TaskItem): string {
  const state = String(t.state || '')
  if (state) return state
  const status = String(t.status ?? '')
  return LEGACY_STATUS[status] || 'interrupted'
}

export function isTaskActive(t: TaskItem): boolean {
  return ACTIVE.has(taskStateKey(t))
}

export function isTaskSuccess(t: TaskItem): boolean {
  const s = taskStateKey(t)
  return s === 'success' || s === 'completed'
}

export function taskStateLabel(t: TaskItem): string {
  if (t.state_label) return t.state_label
  const map: Record<string, string> = {
    pending: '等待中',
    running: '运行中',
    retry_wait: '等待重试',
    paused: '已暂停',
    success: '已完成',
    completed: '已完成',
    failed: '已失败',
    cancelled: '已取消',
    interrupted: '已中断',
  }
  return map[taskStateKey(t)] || '未知'
}

export function taskStateType(t: TaskItem): 'default' | 'info' | 'warning' | 'success' | 'error' {
  switch (taskStateKey(t)) {
    case 'running':
      return 'info'
    case 'pending':
    case 'retry_wait':
      return 'warning'
    case 'paused':
      return 'default'
    case 'success':
    case 'completed':
      return 'success'
    case 'failed':
    case 'interrupted':
      return 'error'
    default:
      return 'default'
  }
}

export const useTaskStore = defineStore('tasks', {
  state: (): TaskState => ({
    items: [],
    newSuccesses: [],
    loading: false,
    error: '',
    loadedAt: 0,
    timer: null,
    drawerOpen: false,
    focusTaskId: '',
    focusSeq: 0,
  }),
  getters: {
    activeCount: (s) => s.items.filter(isTaskActive).length,
    activeItems: (s) => s.items.filter(isTaskActive),
  },
  actions: {
    async refresh(silent = false, force = false) {
      if (this.loading && !force) return
      const seq = ++refreshSeq
      this.loading = true
      try {
        const r = await api.tasks()
        if (seq !== refreshSeq) return
        const list = Array.isArray(r) ? r : Array.isArray(r.tasks) ? r.tasks : []
        // 首次轮询只建立基线。之后也要捕获在两次轮询之间就已完成的短任务。
        const previous = new Map(this.items.map((t) => [String(t.id), t]))
        const completed = list.filter((t) => {
          if (!isTaskSuccess(t)) return false
          const before = previous.get(String(t.id))
          return before ? !isTaskSuccess(before) : this.loadedAt !== 0
        })
        if (completed.length) this.newSuccesses = completed
        this.items = list
        this.error = ''
        this.loadedAt = Date.now()
      } catch (e) {
        if (seq === refreshSeq && !silent) this.error = errorMessage(e)
      } finally {
        if (seq === refreshSeq) this.loading = false
      }
    },
    // 打开任务中心；传入刚创建的任务（或任务 id）时先放入列表并自动展开该任务。
    openTaskCenter(task?: Partial<TaskItem> | string | null) {
      if (task && typeof task === 'object' && task.id != null && String(task.id)) {
        const item = { ...task, id: String(task.id) } as TaskItem
        const existing = this.items.find((x) => String(x.id) === item.id)
        // 创建接口返回时任务可能已经完成，或已被并发轮询观察到。
        if (isTaskSuccess(item) && (!existing || !isTaskSuccess(existing))) this.newSuccesses = [item]
        if (!existing || isTaskActive(existing)) {
          this.items = [item, ...this.items.filter((x) => String(x.id) !== item.id)]
        }
        this.focusTaskId = item.id
      } else if (typeof task === 'string' && task) {
        this.focusTaskId = task
      } else {
        this.focusTaskId = ''
      }
      this.focusSeq += 1
      this.drawerOpen = true
      this.scheduleNextPoll()
      void this.refresh(true, true)
    },
    closeTaskCenter() {
      this.drawerOpen = false
      this.focusTaskId = ''
      this.scheduleNextPoll()
    },
    scheduleNextPoll() {
      if (this.timer !== null) {
        window.clearTimeout(this.timer)
        this.timer = null
      }
      if (!pollingActive) return
      // The task view may already be loading the first list when polling starts.
      const fast = this.loading || this.activeCount > 0 || this.drawerOpen
      const delay = fast ? fastIntervalMs : IDLE_INTERVAL_MS
      this.timer = window.setTimeout(async () => {
        this.timer = null
        if (!pollingActive) return
        if (!document.hidden) await this.refresh(true)
        this.scheduleNextPoll()
      }, delay)
    },
    startPolling(intervalMs = 4000) {
      fastIntervalMs = intervalMs
      if (pollingActive) return
      pollingActive = true
      void this.refresh(true).finally(() => this.scheduleNextPoll())
      visibilityListener = () => {
        if (!document.hidden && pollingActive) {
          void this.refresh(true).finally(() => this.scheduleNextPoll())
        }
      }
      document.addEventListener('visibilitychange', visibilityListener)
    },
    stopPolling() {
      pollingActive = false
      ++refreshSeq
      if (this.timer !== null) {
        window.clearTimeout(this.timer)
        this.timer = null
      }
      if (visibilityListener) {
        document.removeEventListener('visibilitychange', visibilityListener)
        visibilityListener = null
      }
      this.$reset()
    },
  },
})

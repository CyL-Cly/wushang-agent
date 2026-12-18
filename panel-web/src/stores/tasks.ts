import { defineStore } from 'pinia'
import { api, type TaskItem } from '../api'
import { errorMessage } from '../api/client'

interface TaskState {
  items: TaskItem[]
  loading: boolean
  error: string
  loadedAt: number
  timer: number | null
}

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
    loading: false,
    error: '',
    loadedAt: 0,
    timer: null,
  }),
  getters: {
    activeCount: (s) => s.items.filter(isTaskActive).length,
    activeItems: (s) => s.items.filter(isTaskActive),
  },
  actions: {
    async refresh(silent = false) {
      if (this.loading) return
      this.loading = true
      try {
        const r = await api.tasks()
        const list = Array.isArray(r) ? r : Array.isArray(r.tasks) ? r.tasks : []
        this.items = list || []
        this.error = ''
        this.loadedAt = Date.now()
      } catch (e) {
        if (!silent) this.error = errorMessage(e)
      } finally {
        this.loading = false
      }
    },
    startPolling(intervalMs = 4000) {
      if (this.timer !== null) return
      void this.refresh(true)
      this.timer = window.setInterval(() => {
        if (document.hidden) return
        void this.refresh(true)
      }, intervalMs)
    },
    stopPolling() {
      if (this.timer !== null) {
        window.clearInterval(this.timer)
        this.timer = null
      }
    },
  },
})
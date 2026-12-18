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

const FINISHED = new Set(['completed', 'failed', 'cancelled'])

export function isTaskActive(t: TaskItem): boolean {
  if (t.state) return !FINISHED.has(String(t.state))
  return !FINISHED.has(String(t.status || ''))
}

export function taskStateLabel(t: TaskItem): string {
  if (t.state_label) return t.state_label
  const map: Record<string, string> = {
    pending: '等待中',
    running: '运行中',
    retry_wait: '等待重试',
    paused: '已暂停',
    completed: '已完成',
    failed: '已失败',
    cancelled: '已取消',
    interrupted: '已中断',
  }
  return map[String(t.state || '')] || String(t.state || t.status || '未知')
}

export function taskStateType(t: TaskItem): 'default' | 'info' | 'warning' | 'success' | 'error' {
  switch (String(t.state || '')) {
    case 'running':
      return 'info'
    case 'pending':
    case 'retry_wait':
      return 'warning'
    case 'paused':
      return 'default'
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
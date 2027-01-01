import type { TaskDetail, TaskItem, TaskRun } from '../api'

type TaskState = Pick<TaskItem, 'state' | 'status'>
const legacyStates: Record<string, string> = { 0: 'running', 1: 'success', 2: 'failed', 3: 'cancelled' }
const activeStates = new Set(['pending', 'running', 'retry_wait', 'paused'])

export function taskStateKey(task: TaskState): string {
  if (task.state) return task.state
  return legacyStates[String(task.status ?? '')] || 'interrupted'
}

export function isTaskActive(task: TaskState): boolean {
  return activeStates.has(taskStateKey(task))
}

export function isTaskSuccess(task: TaskState): boolean {
  const state = taskStateKey(task)
  return state === 'success' || state === 'completed'
}

export const taskFilters = [
  { key: 'all', label: '全部' },
  { key: 'failed', label: '失败' },
  { key: 'retry_wait', label: '等待重试' },
  { key: 'running', label: '运行中' },
  { key: 'success', label: '成功' },
  { key: 'cancelled', label: '已取消' },
] as const

// 抽屉保留「进行中」汇总入口，包含等待、暂停和重试中的任务。
export type TaskFilter = (typeof taskFilters)[number]['key'] | 'active'

function statusGroup(task: TaskState): TaskFilter | undefined {
  const state = taskStateKey(task)
  switch (state) {
    case 'failed':
    case 'interrupted': return 'failed'
    case 'success':
    case 'completed': return 'success'
    case 'retry_wait':
    case 'running':
    case 'cancelled': return state
  }
}

export function filterTasks<T extends TaskState>(tasks: readonly T[], filter: TaskFilter): T[] {
  if (filter === 'all') return [...tasks]
  if (filter === 'active') return tasks.filter(isTaskActive)
  return tasks.filter((task) => statusGroup(task) === filter)
}

export function countTasks(tasks: readonly TaskState[]): Record<TaskFilter, number> {
  const counts = { all: tasks.length, active: 0, failed: 0, retry_wait: 0, running: 0, success: 0, cancelled: 0 }
  for (const task of tasks) {
    if (isTaskActive(task)) counts.active++
    const group = statusGroup(task)
    if (group) counts[group]++
  }
  return counts
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return '—'
  const total = Math.floor(seconds)
  const hours = Math.floor(total / 3600)
  const minutes = Math.floor(total / 60) % 60
  return [hours && `${hours}h`, minutes && `${minutes}m`, `${total % 60}s`].filter(Boolean).join(' ')
}

// 接口时间单位为秒。只有确实还在运行的尝试才使用当前时间。
export function runDuration(run: TaskRun, now: number): string {
  const end = run.finished || (taskStateKey(run) === 'running' ? now : 0)
  if (!run.started || run.started < 0 || !end) return '—'
  return formatDuration(end - run.started)
}

export function taskRuns(detail: TaskDetail | null) {
  const runs = detail?.runs ?? detail?.task_runs
  if (!Array.isArray(runs)) return []
  return runs.map((run, index) => ({
    ...run,
    attempt: run.attempt ?? run.attempt_no ?? index + 1,
  })).sort((a, b) => a.attempt - b.attempt)
}

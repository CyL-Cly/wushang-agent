import { ref } from 'vue'
import type { TaskLogLevelFilter } from '../utils/taskLogs'

// 任务中心页与展开日志卡片共享的日志视图偏好。
// 关键词与级别在离开任务中心页时重置；自动吸底作为用户偏好保留。
const logKeyword = ref('')
const logLevel = ref<TaskLogLevelFilter>('all')
const autoScroll = ref(true)

export function useTaskLogPrefs() {
  return { logKeyword, logLevel, autoScroll }
}

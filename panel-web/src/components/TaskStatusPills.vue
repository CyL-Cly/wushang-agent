<script setup lang="ts">
import { computed } from 'vue'
import { NButton } from 'naive-ui'
import type { TaskItem } from '../api'
import { countTasks, taskFilters, type TaskFilter } from '../utils/taskCenter'

const props = defineProps<{ tasks: TaskItem[]; includeActive?: boolean }>()
const selected = defineModel<TaskFilter>({ required: true })
const counts = computed(() => countTasks(props.tasks))
const filters = computed(() => props.includeActive
  ? [{ key: 'active' as const, label: '进行中' }, ...taskFilters]
  : taskFilters)
</script>

<template>
  <div class="task-status-pills" role="group" aria-label="任务状态筛选">
    <n-button
      v-for="{ key, label } in filters"
      :key="key"
      round
      secondary
      :size="includeActive ? 'tiny' : 'small'"
      :type="selected === key ? 'primary' : 'default'"
      :aria-pressed="selected === key"
      :data-status="key"
      @click="selected = key"
    >
      {{ label }}<span class="ws-num pill-count">{{ counts[key] }}</span>
    </n-button>
  </div>
</template>

<style scoped>
.task-status-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 10px;
}
.pill-count {
  margin-left: 6px;
  font-weight: 600;
}
</style>

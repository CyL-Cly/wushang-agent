<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { NButton, NDrawer, NDrawerContent, NEmpty, NIcon, NSpin } from 'naive-ui'
import { RefreshCw } from 'lucide-vue-next'
import TaskCard from './TaskCard.vue'
import TaskStatusPills from './TaskStatusPills.vue'
import { useTaskStore } from '../stores/tasks'
import { filterTasks, type TaskFilter } from '../utils/taskCenter'

const props = defineProps<{ show: boolean }>()
const emit = defineEmits<{ (e: 'update:show', v: boolean): void }>()
const store = useTaskStore()
const status = ref<TaskFilter>('active')

const list = computed(() =>
  filterTasks(store.items, status.value).sort((a, b) => Number(b.created || 0) - Number(a.created || 0)),
)

// 抽屉打开或再次聚焦新任务时：带任务打开则切到「全部」并展开该任务，手动打开回到「进行中」。
const openSignal = computed(() => (props.show ? store.focusSeq : -1))
watch(openSignal, (sig) => {
  if (sig < 0) return
  status.value = store.focusTaskId ? 'all' : 'active'
})
</script>

<template>
  <n-drawer :show="show" :width="560" placement="right" @update:show="emit('update:show', $event)">
    <n-drawer-content :title="`任务中心（${store.activeCount} 个进行中）`" closable body-content-style="padding: 12px; background: var(--ws-bg);">
      <template #header>
        <div style="display: flex; align-items: center; gap: 8px">
          <span>任务中心</span>
          <span class="ws-muted" style="font-size: 12px; font-weight: normal">进行中 {{ store.activeCount }}</span>
        </div>
      </template>
      <template #footer>
        <div style="display: flex; justify-content: space-between; width: 100%; align-items: center">
          <router-link class="ws-link" to="/tasks" @click="store.closeTaskCenter()">全部后台任务</router-link>
          <n-button size="small" secondary :loading="store.loading" @click="store.refresh()">
            <template #icon><n-icon :component="RefreshCw" /></template>刷新
          </n-button>
        </div>
      </template>

      <task-status-pills v-model="status" :tasks="store.items" include-active />
      <n-spin :show="store.loading && store.items.length === 0">
        <n-empty
          v-if="!list.length"
          size="small"
          :description="store.items.length ? '没有符合筛选条件的任务' : '暂无任务记录'"
          style="padding: 16px 0"
        >
          <template v-if="store.items.length" #extra>
            <n-button size="tiny" secondary @click="status = 'all'">查看全部任务</n-button>
          </template>
        </n-empty>
        <task-card
          v-for="t in list"
          :key="`${status}:${t.id}`"
          :task="t"
          :default-open="status === 'active' || String(t.id) === store.focusTaskId"
          :focus-seq="String(t.id) === store.focusTaskId ? store.focusSeq : 0"
          @changed="store.refresh()"
        />
      </n-spin>
    </n-drawer-content>
  </n-drawer>
</template>

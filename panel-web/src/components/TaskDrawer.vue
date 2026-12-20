<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { NButton, NDrawer, NDrawerContent, NEmpty, NIcon, NSpin, NTabPane, NTabs } from 'naive-ui'
import { RefreshCw } from 'lucide-vue-next'
import TaskCard from './TaskCard.vue'
import { useTaskStore } from '../stores/tasks'

const props = defineProps<{ show: boolean }>()
const emit = defineEmits<{ (e: 'update:show', v: boolean): void }>()
const store = useTaskStore()
const tab = ref<'active' | 'all'>('active')

const activeItems = computed(() => store.activeItems)
const allItems = computed(() =>
  [...store.items].sort((a, b) => Number(b.created || 0) - Number(a.created || 0)),
)

// 抽屉打开或再次聚焦新任务时：带任务打开则切到「全部」并展开该任务，手动打开回到「进行中」。
const openSignal = computed(() => (props.show ? store.focusSeq : -1))
watch(openSignal, (sig) => {
  if (sig < 0) return
  tab.value = store.focusTaskId ? 'all' : 'active'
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

      <n-tabs v-model:value="tab" type="line" size="small">
        <n-tab-pane name="active" :tab="`进行中 (${activeItems.length})`">
          <n-spin :show="store.loading && store.items.length === 0">
            <n-empty v-if="activeItems.length === 0" description="当前没有进行中的任务" style="padding: 32px 0" />
            <task-card v-for="t in activeItems" :key="t.id" :task="t" default-open @changed="store.refresh()" />
          </n-spin>
        </n-tab-pane>
        <n-tab-pane name="all" :tab="`全部 (${allItems.length})`">
          <n-empty v-if="allItems.length === 0" description="暂无任务记录" style="padding: 32px 0" />
          <task-card
            v-for="t in allItems"
            :key="t.id"
            :task="t"
            :default-open="String(t.id) === store.focusTaskId"
            :focus-seq="String(t.id) === store.focusTaskId ? store.focusSeq : 0"
            @changed="store.refresh()"
          />
        </n-tab-pane>
      </n-tabs>
    </n-drawer-content>
  </n-drawer>
</template>

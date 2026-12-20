<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { NButton, NEmpty, NIcon, NInput, NSpin, NTabs, NTabPane } from 'naive-ui'
import { RefreshCw, Search } from 'lucide-vue-next'
import TaskCard from '../components/TaskCard.vue'
import { isTaskActive, isTaskSuccess, taskStateKey, useTaskStore } from '../stores/tasks'

const store = useTaskStore()
const tab = ref<'all' | 'active' | 'success' | 'failed'>('all')
const keyword = ref('')

const sorted = computed(() => [...store.items].sort((a, b) => Number(b.created || 0) - Number(a.created || 0)))

function inTab(t: (typeof store.items)[number], k: typeof tab.value): boolean {
  if (k === 'all') return true
  if (k === 'active') return isTaskActive(t)
  if (k === 'success') return isTaskSuccess(t)
  return ['failed', 'cancelled', 'interrupted'].includes(taskStateKey(t))
}

const counts = computed(() => ({
  all: store.items.length,
  active: store.items.filter((t) => inTab(t, 'active')).length,
  success: store.items.filter((t) => inTab(t, 'success')).length,
  failed: store.items.filter((t) => inTab(t, 'failed')).length,
}))

const list = computed(() => {
  const q = keyword.value.trim().toLowerCase()
  return sorted.value.filter((t) => {
    if (!inTab(t, tab.value)) return false
    if (!q) return true
    return `${t.name || ''} ${t.kind || ''} ${t.id || ''}`.toLowerCase().includes(q)
  })
})

function onManualRefresh() {
  void store.refresh()
}

onMounted(() => {
  void store.refresh()
  window.addEventListener('ws:refresh', onManualRefresh)
})
onBeforeUnmount(() => window.removeEventListener('ws:refresh', onManualRefresh))
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">后台任务</h1>
        <div class="ws-muted task-sub">在这里查看<router-link class="ws-link" to="/software">软件安装</router-link>、<router-link class="ws-link" to="/ssl/certificates">证书签发</router-link>和<router-link class="ws-link" to="/cron">计划任务</router-link>的进度。展开任务可查看实时日志。</div>
      </div>
      <div class="task-tools">
        <n-input v-model:value="keyword" placeholder="搜索任务名称、类型或编号" clearable size="small" style="width: 220px">
          <template #prefix><n-icon :component="Search" /></template>
        </n-input>
        <n-button size="small" secondary :loading="store.loading" @click="store.refresh()">
          <template #icon><n-icon :component="RefreshCw" /></template>刷新
        </n-button>
      </div>
    </div>

    <n-tabs v-model:value="tab" type="line" size="small">
      <n-tab-pane name="all" :tab="`全部 (${counts.all})`" />
      <n-tab-pane name="active" :tab="`进行中 (${counts.active})`" />
      <n-tab-pane name="success" :tab="`已完成 (${counts.success})`" />
      <n-tab-pane name="failed" :tab="`失败/取消 (${counts.failed})`" />
    </n-tabs>

    <n-spin :show="store.loading && store.items.length === 0">
      <n-empty v-if="list.length === 0" description="暂无符合条件的任务" style="padding: 48px 0" />
      <task-card v-for="t in list" :key="t.id" :task="t" @changed="store.refresh()" />
    </n-spin>
  </div>
</template>

<style scoped>
.task-sub {
  font-size: 12px;
  margin-top: 4px;
}
.task-tools {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}
</style>

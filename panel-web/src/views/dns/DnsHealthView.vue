<script setup lang="ts">
import { computed, h, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { NAlert, NButton, NCard, NDataTable, NSelect, NSpace, NTag, useMessage, type DataTableColumns } from 'naive-ui'
import { RefreshCw } from 'lucide-vue-next'
import { dnsApi, type FailoverRule, type HealthCheck } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'

const message = useMessage()
const route = useRoute()
const rules = ref<FailoverRule[]>([])
const ruleId = ref<number | null>(null)
const checks = useAsync(() => dnsApi.health(ruleId.value || undefined, 200))

const ruleOptions = computed(() => [
  { label: '全部策略', value: 0 },
  ...rules.value.map((r) => ({ label: `${r.name}（${r.domain}）`, value: r.id })),
])

const ruleName = (id: number) => {
  const r = rules.value.find((x) => x.id === id)
  return r ? `${r.name} · ${r.domain}` : `#${id}`
}

const columns = computed<DataTableColumns<HealthCheck>>(() => [
  { title: '时间', key: 't', width: 170, render: (r) => formatTime(r.t) },
  { title: '策略', key: 'rule_id', minWidth: 200, render: (r) => ruleName(r.rule_id) },
  { title: '目标 IP', key: 'target_ip', minWidth: 150, render: (r) => h('span', { class: 'ws-mono' }, r.target_ip) },
  {
    title: '结果',
    key: 'ok',
    width: 100,
    render: (r) => h(NTag, { size: 'small', bordered: false, type: r.ok ? 'success' : 'error' }, { default: () => (r.ok ? '正常' : '失败') }),
  },
  { title: '延迟', key: 'latency_ms', width: 90, render: (r) => `${r.latency_ms}ms` },
  { title: '状态码', key: 'status_code', width: 90, render: (r) => (r.status_code ? String(r.status_code) : '-') },
  { title: '错误信息', key: 'error', minWidth: 200, render: (r) => r.error || '-' },
])

onMounted(async () => {
  try {
    rules.value = (await dnsApi.failover()).rules
    const id = Number(route.query.rule)
    if (rules.value.some((r) => r.id === id)) ruleId.value = id
  } catch (e) {
    message.error('获取策略失败：' + errorMessage(e))
  }
  await checks.run()
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">解析监控</h1>
        <div class="ws-muted head-sub"><router-link class="ws-link" to="/domains/failover">故障切换策略</router-link>的最近健康检查结果；每条策略保留最近 1000 条记录。</div>
      </div>
      <n-space>
        <n-select v-model:value="ruleId" :options="ruleOptions" style="width: 240px" @update:value="checks.run()" />
        <n-button secondary @click="checks.run()">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="!rules.length" type="info" :show-icon="true" style="margin-bottom: 12px">
      还没有故障切换策略。<router-link class="ws-link" to="/domains/failover">去创建策略</router-link>
    </n-alert>

    <n-card :bordered="true" content-style="padding: 0">
      <n-data-table
        :columns="columns"
        :data="checks.data.value?.checks || []"
        :loading="checks.loading.value"
        :row-key="(r: HealthCheck) => r.id"
        size="small"
        style="min-height: 200px"
      />
    </n-card>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
</style>

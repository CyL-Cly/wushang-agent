<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { NButton, NCard, NDataTable, NInput, NSelect, NSpace, NSwitch, NTag, useMessage, type DataTableColumns } from 'naive-ui'
import { RefreshCw, ListTree } from 'lucide-vue-next'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import { dnsApi, type DnsAccount, type DnsZone } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'
import { useTaskStore } from '../../stores/tasks'

const message = useMessage()
const router = useRouter()
const route = useRoute()
const taskStore = useTaskStore()

const accounts = ref<DnsAccount[]>([])
const accountId = ref<number | null>(null)
const keyword = ref('')
const zones = useAsync(() => dnsApi.zones(accountId.value ? accountId.value : undefined))

const accountOptions = computed(() => [
  { label: '全部账号', value: 0 },
  ...accounts.value.map((a) => ({ label: `${a.name}（${a.provider_name}）`, value: a.id })),
])

const filtered = computed(() => {
  const list = zones.data.value || []
  const kw = keyword.value.trim().toLowerCase()
  if (!kw) return list
  return list.filter((z) => z.domain.toLowerCase().includes(kw) || (z.account_name || '').toLowerCase().includes(kw))
})

async function loadAccounts() {
  try {
    accounts.value = await dnsApi.accounts()
  } catch (e) {
    message.error('获取账号失败：' + errorMessage(e))
  }
}

async function toggleAutoIssue(row: DnsZone, value: boolean) {
  try {
    const res = await dnsApi.updateZone(row.id, { auto_issue: value })
    row.auto_issue = value
    const tasks = Number(res.issue_tasks || 0)
    if (!value) {
      message.success('已关闭自动签发')
    } else if (tasks > 0) {
      message.success(`已开启自动签发，已创建 ${tasks} 个证书任务`)
      taskStore.openTaskCenter(res.issue_task_ids?.[0])
      // Certificate rows switch to "issuing" as soon as the tasks start.
      window.setTimeout(() => zones.run(), 1200)
    } else {
      message.success('已开启自动签发（证书已存在或正在签发中）')
      zones.run()
    }
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
    await zones.run()
  }
}

function certTag(row: DnsZone) {
  if (!row.cert_status) return h(NTag, { size: 'small', bordered: false }, { default: () => '无证书' })
  const type = row.cert_status === 'issued' ? 'success' : row.cert_status === 'failed' ? 'error' : 'warning'
  const label = row.cert_status === 'issued' ? '已签发' : row.cert_status === 'failed' ? '签发失败' : row.cert_status
  return h(NTag, { size: 'small', bordered: false, type }, { default: () => label })
}

const columns = computed<DataTableColumns<DnsZone>>(() => [
  {
    title: '域名',
    key: 'domain',
    minWidth: 200,
    render: (row) =>
      h('div', null, [
        h(RouterLink, {
          class: 'zone-domain ws-link', title: '查看解析记录',
          to: { path: '/domains/records', query: { zone: row.id } },
        }, () => row.domain),
        row.name_servers?.length
          ? h('div', { class: 'ws-muted zone-ns' }, 'NS：' + row.name_servers.slice(0, 4).join('、'))
          : null,
      ]),
  },
  { title: '账号', key: 'account_name', minWidth: 140, render: (row) => row.account_name || '-' },
  {
    title: '状态',
    key: 'status',
    minWidth: 190,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          row.lost
            ? h(NTag, { size: 'small', type: 'warning', bordered: false }, { default: () => '已失联' })
            : h(NTag, { size: 'small', type: 'success', bordered: false }, { default: () => '托管中' }),
          row.authoritative
            ? h(NTag, { size: 'small', type: 'info', bordered: false }, { default: () => '权威' })
            : h(NTag, { size: 'small', type: 'warning', bordered: false }, { default: () => '归属冲突' }),
        ],
      }),
  },
  { title: '记录数', key: 'record_count', width: 90, render: (row) => String(row.record_count ?? 0) },
  {
    title: '证书', key: 'cert', width: 110,
    render: (row) => {
      const issue = !row.cert_status && !row.lost && row.authoritative
      return h(RouterLink, {
        class: 'ws-link', title: issue ? '申请证书' : '查看域名证书',
        to: { path: '/ssl/certificates', query: issue ? { issue: row.domain } : { domain: row.domain } },
      }, () => certTag(row))
    },
  },
  {
    title: '自动签发',
    key: 'auto_issue',
    width: 110,
    render: (row) =>
      h(NSwitch, {
        value: row.auto_issue,
        size: 'small',
        disabled: row.lost || !row.authoritative,
        'onUpdate:value': (v: boolean) => toggleAutoIssue(row, v),
      }),
  },
  { title: '同步时间', key: 'synced_at', minWidth: 160, render: (row) => (row.synced_at ? formatTime(row.synced_at) : '-') },
  {
    title: '操作',
    key: 'actions',
    width: 110,
    render: (row) =>
      h(NButton, { size: 'tiny', secondary: true, onClick: () => router.push({ path: '/domains/records', query: { zone: row.id } }) }, {
        icon: () => h(ListTree, { size: 13 }),
        default: () => '解析记录',
      }),
  },
])

// 有域名处于证书签发中时自动刷新列表，签发结束后自动停止轮询。
const hasIssuing = computed(() => (zones.data.value || []).some((z) => z.cert_status === 'issuing'))
let issuingTimer: number | null = null
function stopIssuingPoll() {
  if (issuingTimer !== null) {
    window.clearInterval(issuingTimer)
    issuingTimer = null
  }
}
watch(hasIssuing, (on) => {
  stopIssuingPoll()
  if (!on) return
  issuingTimer = window.setInterval(() => {
    if (!document.hidden) void zones.poll()
  }, 3000)
})
onBeforeUnmount(stopIssuingPoll)

onMounted(async () => {
  await loadAccounts()
  const id = Number(route.query.account)
  if (accounts.value.some((a) => a.id === id)) accountId.value = id
  await zones.run()
})

watch(() => taskStore.newSuccesses, (completed) => {
  if (completed.some((t) => t.kind === 'dns-sync')) void zones.poll()
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">域名列表</h1>
        <div class="ws-muted head-sub">
          域名来自已保存的 <router-link class="ws-link" to="/domains/accounts">DNS 账号</router-link>。失联表示账号中已不存在该域名，<router-link class="ws-link" to="/ssl/certificates">证书</router-link>与<router-link class="ws-link" to="/sites">网站配置</router-link>保持不变。
        </div>
      </div>
      <n-space>
        <n-select
          v-model:value="accountId"
          :options="accountOptions"
          style="width: 220px"
          @update:value="zones.run()"
        />
        <n-input v-model:value="keyword" placeholder="搜索域名或账号" clearable style="width: 200px" />
        <n-button secondary @click="zones.run()">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
      </n-space>
    </div>

    <n-card :bordered="true" content-style="padding: 0">
      <n-data-table
        :columns="columns"
        :data="filtered"
        :loading="zones.loading.value"
        :row-key="(r: DnsZone) => r.id"
        size="small"
        style="min-height: 220px"
      />
    </n-card>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.zone-domain {
  font-weight: 500;
}
.zone-ns {
  font-size: 12px;
}
</style>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { NButton, NDrawer, NDrawerContent, NEmpty, NTag, NTimeline, NTimelineItem } from 'naive-ui'
import { History } from 'lucide-vue-next'
import type { AcmeOrder, Certificate } from '../../api/modules'
import { formatTime } from '../../api/client'
import { formatCooldown, latestRenewal, orderStatus, orderTimeline } from '../../utils/certRenewal'

const props = defineProps<{ cert: Certificate; fallbackOrders?: AcmeOrder[] }>()
const show = ref(false)
const orders = computed(() => orderTimeline(props.cert.acme_orders ?? props.fallbackOrders))
const latest = computed(() => orders.value[0])
const summary = computed(() => latestRenewal(props.cert, latest.value))
// The current certificate list supplies a last result, not an order history.
const lastResult = computed(() => orderStatus(props.cert.last_renew_result))
const statuses = {
  issued: { type: 'success', label: '已签发' },
  issuing: { type: 'info', label: '签发中' },
  failed: { type: 'error', label: '失败' },
  expired: { type: 'warning', label: '已过期' },
} as const
const status = computed(() => statuses[props.cert.status as keyof typeof statuses])

const cooldown = ref('')
watch(() => summary.value.retryAt, (retryAt, _, onCleanup) => {
  let timer: ReturnType<typeof setTimeout> | undefined
  function tick() {
    const now = Date.now()
    cooldown.value = formatCooldown(retryAt, now / 1000)
    if (!cooldown.value) return
    // Wake only at the next displayed minute/second boundary.
    const remaining = retryAt * 1000 - now
    const unit = remaining > 60_000 ? 60_000 : 1000
    timer = setTimeout(tick, remaining % unit || unit)
  }
  tick()
  onCleanup(() => clearTimeout(timer))
}, { immediate: true })

function retryTitle(time: number) {
  return `本地时间 ${formatTime(time)} · UTC ${new Date(time * 1000).toISOString()}`
}
</script>

<template>
  <div class="order-cell">
    <div class="order-line">
      <n-tag v-if="cert.status !== 'failed' || !cooldown" size="small" :bordered="false" :type="status?.type">
        {{ status?.label || cert.status || '未知' }}{{ cert.staging ? '（测试环境）' : '' }}
      </n-tag>
      <span v-else-if="cert.staging" class="ws-muted">测试环境</span>
      <n-tag v-if="latest?.state.type === 'error' && cert.status !== 'failed' && !cooldown" size="small" :bordered="false" type="error">
        {{ latest.kindLabel }}失败
      </n-tag>
      <n-button v-if="orders.length" text size="tiny" type="primary" :aria-label="`查看 ${cert.domain} 的订单记录`" @click="show = true">
        <template #icon><History :size="13" /></template>
        订单记录 · {{ orders.length }}
      </n-button>
    </div>
    <span v-if="!latest && (cert.last_renew_result || cert.last_renew)" :class="lastResult.type === 'error' ? 'reason' : 'ws-muted'">
      最近签发或续期{{ lastResult.label }}{{ cert.last_renew ? ' · ' + formatTime(cert.last_renew) : '' }}
    </span>
    <span v-if="cooldown" class="cooldown" :title="retryTitle(summary.retryAt)">{{ cooldown }}</span>
    <div v-if="summary.reason" class="reason brief" :title="summary.reason">{{ summary.reason }}</div>
  </div>

  <n-drawer v-model:show="show" placement="right" width="min(480px, 100vw)">
    <n-drawer-content title="ACME 订单记录" closable :native-scrollbar="false">
      <div class="order-domain">{{ cert.domain }}</div>
      <div v-if="cooldown" class="cooldown" :title="retryTitle(summary.retryAt)">{{ cooldown }}</div>
      <div v-if="summary.reason && !latest?.reason" class="reason">{{ summary.reason }}</div>
      <n-empty v-if="!orders.length" description="暂无 ACME 订单记录" style="margin-top: 28px" />
      <template v-else>
        <p class="ws-muted">按更新时间从新到旧排列，时间均为本地时间。</p>
        <n-timeline>
          <n-timeline-item v-for="(order, index) in orders" :key="order.id ?? 'item-' + index" :type="order.state.type">
            <template #header>
              <div class="order-line">
                <strong>{{ order.kindLabel }}</strong>
                <span v-if="order.id" class="ws-muted ws-num">#{{ order.id }}</span>
                <n-tag size="small" :bordered="false" :type="order.state.type">{{ order.state.label }}</n-tag>
                <span v-if="index === 0" class="ws-muted">最新</span>
                <span class="ws-muted">尝试 {{ order.attempts ?? '—' }} 次</span>
              </div>
            </template>
            <div class="order-time ws-muted">更新于 {{ order.updated ? formatTime(order.updated) : '未知时间' }}</div>
            <div v-if="order.reason" class="reason">{{ order.reason }}</div>
            <div v-if="order.next_retry && order.next_retry > 0" class="order-time" :title="retryTitle(order.next_retry)">
              {{ index === 0 && cooldown ? '下次重试' : '原定重试' }} · {{ formatTime(order.next_retry) }}
            </div>
          </n-timeline-item>
        </n-timeline>
      </template>
    </n-drawer-content>
  </n-drawer>
</template>

<style scoped>
.order-cell {
  display: grid;
  justify-items: start;
  gap: 5px;
  font-size: 12px;
}
.order-line {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.order-domain {
  font-weight: 600;
  margin-bottom: 8px;
  overflow-wrap: anywhere;
}
.order-time,
.reason {
  margin-top: 4px;
  overflow-wrap: anywhere;
}
.reason {
  color: var(--n-error-color, #d03050);
}
.brief {
  display: -webkit-box;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
  overflow: hidden;
  margin-top: 0;
}
.cooldown {
  display: inline-block;
  padding: 3px 7px;
  background: color-mix(in srgb, #f59e0b 15%, transparent);
  border-inline-start: 3px solid #f59e0b;
  border-radius: 4px;
  font-size: 12px;
  overflow-wrap: anywhere;
}
</style>

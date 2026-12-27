<script setup lang="ts">
import { computed } from 'vue'
import { NTag } from 'naive-ui'
import { certExpiryInfo } from '../utils/certExpiry'

const props = withDefaults(
  defineProps<{
    daysLeft?: number | null
    expires?: number | string
    notAfter?: string
    status?: string
    compact?: boolean
    size?: 'tiny' | 'small' | 'medium'
  }>(),
  { compact: false, size: 'small' },
)

const info = computed(() =>
  certExpiryInfo({
    days_left: props.daysLeft,
    expires: props.expires,
    not_after: props.notAfter,
    status: props.status,
  }),
)

const tagColor = computed(() =>
  info.value.level === 'expired'
    ? { color: '#b91c1c', textColor: '#ffffff', borderColor: '#b91c1c' }
    : undefined,
)
</script>

<template>
  <n-tag
    :type="info.tagType"
    :size="size"
    :bordered="false"
    :color="tagColor"
    class="cert-expiry-tag"
    :class="`level-${info.level}`"
    :data-level="info.level"
    :title="info.tooltip"
  >
    {{ compact ? info.shortLabel : info.label }}
  </n-tag>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { NTooltip } from 'naive-ui'

const props = withDefaults(
  defineProps<{
    percentage: number
    label: string
    statusText?: string
    subtext?: string
    tooltip?: string
    size?: number
    clickable?: boolean
    colorOverride?: string
  }>(),
  {
    statusText: '',
    subtext: '',
    tooltip: '',
    size: 104,
    clickable: false,
    colorOverride: '',
  },
)

const emit = defineEmits<{ (e: 'click'): void }>()

const clamped = computed(() => {
  const n = Number(props.percentage)
  if (!isFinite(n)) return 0
  return Math.max(0, Math.min(100, n))
})

const strokeWidth = 8
const radius = computed(() => (props.size - strokeWidth) / 2)
const circumference = computed(() => 2 * Math.PI * radius.value)
const dashOffset = computed(() => circumference.value * (1 - clamped.value / 100))

const strokeColor = computed(() => {
  if (props.colorOverride) return props.colorOverride
  if (clamped.value >= 90) return '#ef4444'
  if (clamped.value >= 75) return '#f59e0b'
  return 'var(--ws-primary)'
})

const displayPct = computed(() => {
  const v = clamped.value
  return v >= 100 ? '100' : v < 1 && v > 0 ? v.toFixed(1) : v.toFixed(1)
})

function onClick() {
  if (props.clickable) emit('click')
}
</script>

<template>
  <n-tooltip :disabled="!tooltip" trigger="hover" placement="bottom">
    <template #trigger>
      <div
        class="gauge-item"
        :class="{ clickable }"
        :role="clickable ? 'button' : undefined"
        :tabindex="clickable ? 0 : undefined"
        @click="onClick"
        @keydown.enter="onClick"
      >
        <div class="gauge-ring" :style="{ width: size + 'px', height: size + 'px' }">
          <svg :width="size" :height="size" :viewBox="`0 0 ${size} ${size}`" class="gauge-svg">
            <circle
              class="gauge-track"
              :cx="size / 2"
              :cy="size / 2"
              :r="radius"
              :stroke-width="strokeWidth"
              fill="none"
            />
            <circle
              class="gauge-fill"
              :cx="size / 2"
              :cy="size / 2"
              :r="radius"
              :stroke-width="strokeWidth"
              fill="none"
              stroke-linecap="round"
              :stroke="strokeColor"
              :stroke-dasharray="circumference"
              :stroke-dashoffset="dashOffset"
            />
          </svg>
          <div class="gauge-center">
            <span class="gauge-val ws-num">{{ displayPct }}<small>%</small></span>
          </div>
        </div>
        <div class="gauge-label" :title="label">{{ label }}</div>
        <div v-if="statusText" class="gauge-status" :style="{ color: strokeColor }">{{ statusText }}</div>
        <div v-else-if="subtext" class="gauge-sub ws-muted ws-num" :title="subtext">{{ subtext }}</div>
        <div v-if="statusText && subtext" class="gauge-sub ws-muted ws-num" :title="subtext">{{ subtext }}</div>
      </div>
    </template>
    <div class="gauge-tip">{{ tooltip }}</div>
  </n-tooltip>
</template>

<style scoped>
.gauge-item {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  padding: 10px 8px 8px;
  border-radius: 8px;
  min-width: 0;
  transition: background-color 0.15s ease, transform 0.15s ease;
}
.gauge-item.clickable {
  cursor: pointer;
}
.gauge-item.clickable:hover {
  background: var(--ws-bg-soft);
  transform: translateY(-2px);
}
.gauge-ring {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
}
.gauge-svg {
  transform: rotate(-90deg);
}
.gauge-track {
  stroke: var(--ws-border);
  opacity: 0.7;
}
.gauge-fill {
  transition: stroke-dashoffset 0.55s cubic-bezier(0.22, 1, 0.36, 1), stroke 0.25s ease;
}
.gauge-center {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  pointer-events: none;
}
.gauge-val {
  font-size: 20px;
  font-weight: 700;
  line-height: 1;
  color: var(--ws-text);
}
.gauge-val small {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--ws-text-2);
  margin-left: 1px;
}
.gauge-label {
  margin-top: 8px;
  font-size: 13px;
  font-weight: 600;
  color: var(--ws-text);
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.gauge-status {
  font-size: 11.5px;
  font-weight: 500;
  margin-top: 2px;
}
.gauge-sub {
  font-size: 11.5px;
  margin-top: 2px;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.gauge-tip {
  font-size: 12px;
  line-height: 1.5;
  white-space: pre-line;
}
</style>

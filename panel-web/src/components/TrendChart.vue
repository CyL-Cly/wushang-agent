<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { formatBytes } from '../api/client'

export interface TrendSeries {
  name: string
  data: number[]
  color: string
}

const props = withDefaults(
  defineProps<{
    series: TrendSeries[]
    times?: number[]
    mode?: 'percent' | 'rate' | 'bytes'
    height?: number
    dark?: boolean
  }>(),
  { times: () => [], mode: 'percent', height: 200, dark: false },
)

const el = ref<HTMLDivElement | null>(null)
let chart: { setOption: (o: unknown, notMerge?: boolean) => void; resize: () => void; dispose: () => void } | null = null
let ro: ResizeObserver | null = null
let disposed = false

const hasData = computed(() => props.series.some((s) => Array.isArray(s.data) && s.data.length > 0))

function timeLabels(): string[] {
  const n = props.times.length
  return props.times
    .map((t) => {
      const d = new Date(Number(t) * 1000)
      if (isNaN(d.getTime())) return ''
      const p = (x: number) => String(x).padStart(2, '0')
      return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
    })
    .slice(-Math.max(n, 0))
}

function formatValue(v: number): string {
  const num = Number(v || 0)
  if (props.mode === 'percent') return `${num.toFixed(1)}%`
  if (props.mode === 'bytes') return formatBytes(num, 1)
  return formatBytes(num, 1) + '/s'
}

function formatAxisLabel(v: number): string {
  const num = Number(v || 0)
  if (props.mode === 'percent') return `${num}%`
  const short = formatBytes(num, 0).replace(' ', '')
  return props.mode === 'bytes' ? short : short + '/s'
}

function render() {
  if (!chart) return
  const labels = timeLabels()
  const axisText = props.dark ? '#94a3b8' : '#64748b'
  const split = props.dark ? 'rgba(148,163,184,0.14)' : 'rgba(100,116,139,0.14)'
  const tipBg = props.dark ? 'rgba(23, 27, 36, 0.94)' : 'rgba(255, 255, 255, 0.96)'
  const tipBorder = props.dark ? '#2a3140' : '#e4e8ef'
  const tipText = props.dark ? '#e2e8f0' : '#1e293b'
  const len = Math.max(labels.length, ...props.series.map((s) => s.data.length), 0)
  const xData = Array.from({ length: len }, (_, i) => {
    const idx = i - (len - labels.length)
    return idx >= 0 && labels[idx] !== undefined ? labels[idx] : ''
  })
  chart.setOption(
    {
      animation: false,
      grid: { left: 54, right: 16, top: 30, bottom: 24 },
      tooltip: {
        trigger: 'axis',
        backgroundColor: tipBg,
        borderColor: tipBorder,
        borderWidth: 1,
        textStyle: { color: tipText, fontSize: 12 },
        axisPointer: {
          type: 'line',
          lineStyle: { color: axisText, width: 1, type: 'dashed' },
        },
        valueFormatter: (v: number) => formatValue(v),
      },
      legend: { top: 0, right: 8, itemWidth: 12, itemHeight: 8, textStyle: { color: axisText, fontSize: 11.5 } },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: xData,
        axisLine: { lineStyle: { color: split } },
        axisLabel: { color: axisText, fontSize: 10.5 },
        axisTick: { show: false },
      },
      yAxis: {
        type: 'value',
        min: 0,
        max: props.mode === 'percent' ? 100 : undefined,
        splitLine: { lineStyle: { color: split, type: 'dashed' } },
        axisLabel: {
          color: axisText,
          fontSize: 10.5,
          formatter: (v: number) => formatAxisLabel(v),
        },
      },
      series: props.series.map((s) => {
        const padded = [...Array(Math.max(0, len - s.data.length)).fill(null), ...s.data.map((v) => Number(v || 0))]
        return {
          name: s.name,
          type: 'line',
          smooth: 0.25,
          showSymbol: false,
          symbolSize: 5,
          data: padded,
          lineStyle: { width: 2, color: s.color },
          itemStyle: { color: s.color },
          areaStyle: {
            color: {
              type: 'linear',
              x: 0,
              y: 0,
              x2: 0,
              y2: 1,
              colorStops: [
                { offset: 0, color: s.color + '44' },
                { offset: 1, color: s.color + '04' },
              ],
            },
          },
        }
      }),
    },
    true,
  )
}

onMounted(async () => {
  const [echarts, { LineChart }, { GridComponent, TooltipComponent, LegendComponent }, { CanvasRenderer }] =
    await Promise.all([
      import('echarts/core'),
      import('echarts/charts'),
      import('echarts/components'),
      import('echarts/renderers'),
    ])
  if (disposed || !el.value) return
  echarts.use([LineChart, GridComponent, TooltipComponent, LegendComponent, CanvasRenderer])
  chart = echarts.init(el.value) as unknown as typeof chart
  render()
  ro = new ResizeObserver(() => chart && chart.resize())
  ro.observe(el.value)
})

watch(() => [props.series, props.times, props.dark, props.mode], render, { deep: true })

onBeforeUnmount(() => {
  disposed = true
  if (ro) ro.disconnect()
  if (chart) chart.dispose()
  chart = null
  ro = null
})
</script>

<template>
  <div class="trend-wrap" :style="{ height: height + 'px' }">
    <div ref="el" class="trend-canvas"></div>
    <div v-if="!hasData" class="trend-empty ws-muted">暂无采样数据</div>
  </div>
</template>

<style scoped>
.trend-wrap {
  position: relative;
  width: 100%;
}
.trend-canvas {
  width: 100%;
  height: 100%;
}
.trend-empty {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 12.5px;
  pointer-events: none;
}
</style>

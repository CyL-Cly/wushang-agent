<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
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
    mode?: 'percent' | 'rate'
    height?: number
    dark?: boolean
  }>(),
  { times: () => [], mode: 'percent', height: 200, dark: false },
)

const el = ref<HTMLDivElement | null>(null)
let chart: { setOption: (o: unknown, notMerge?: boolean) => void; resize: () => void; dispose: () => void } | null = null
let ro: ResizeObserver | null = null
let echartsMod: typeof import('echarts') | null = null
let disposed = false

function timeLabels(): string[] {
  const n = props.times.length
  return props.times.map((t) => {
    const d = new Date(Number(t) * 1000)
    if (isNaN(d.getTime())) return ''
    const p = (x: number) => String(x).padStart(2, '0')
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
  }).slice(-Math.max(n, 0))
}

function render() {
  if (!chart) return
  const labels = timeLabels()
  const axisText = props.dark ? '#9ca3af' : '#6b7280'
  const split = props.dark ? 'rgba(148,163,184,0.15)' : 'rgba(100,116,139,0.14)'
  const len = Math.max(labels.length, ...props.series.map((s) => s.data.length), 0)
  const xData = Array.from({ length: len }, (_, i) => {
    const idx = i - (len - labels.length)
    return idx >= 0 && labels[idx] !== undefined ? labels[idx] : ''
  })
  chart.setOption(
    {
      animation: false,
      grid: { left: 48, right: 16, top: 28, bottom: 24 },
      tooltip: {
        trigger: 'axis',
        valueFormatter: (v: number) =>
          props.mode === 'percent' ? `${Number(v).toFixed(1)}%` : formatBytes(v, 1) + '/s',
      },
      legend: { top: 0, right: 8, itemWidth: 12, itemHeight: 8, textStyle: { color: axisText, fontSize: 11 } },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: xData,
        axisLine: { lineStyle: { color: split } },
        axisLabel: { color: axisText, fontSize: 10, maxLabelCount: 6 },
        axisTick: { show: false },
      },
      yAxis: {
        type: 'value',
        min: 0,
        max: props.mode === 'percent' ? 100 : undefined,
        splitLine: { lineStyle: { color: split } },
        axisLabel: {
          color: axisText,
          fontSize: 10,
          formatter: (v: number) => (props.mode === 'percent' ? `${v}%` : formatBytes(v, 0).replace(' ', '') + '/s'),
        },
      },
      series: props.series.map((s) => {
        const padded = [...Array(Math.max(0, len - s.data.length)).fill(null), ...s.data.map((v) => Number(v || 0))]
        return {
          name: s.name,
          type: 'line',
          smooth: true,
          showSymbol: false,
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
                { offset: 0, color: s.color + '55' },
                { offset: 1, color: s.color + '05' },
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
  const echarts = await import('echarts')
  if (disposed || !el.value) return
  echartsMod = echarts
  chart = echarts.init(el.value) as unknown as typeof chart
  render()
  ro = new ResizeObserver(() => chart && chart.resize())
  ro.observe(el.value)
})

watch(() => [props.series, props.times, props.dark], render, { deep: true })

onBeforeUnmount(() => {
  disposed = true
  if (ro) ro.disconnect()
  if (chart) chart.dispose()
  chart = null
  ro = null
  echartsMod = null
})
</script>

<template>
  <div ref="el" :style="{ height: height + 'px', width: '100%' }"></div>
</template>
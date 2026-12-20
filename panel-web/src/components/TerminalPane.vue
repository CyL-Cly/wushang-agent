<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { Terminal } from '@xterm/xterm'
import type { FitAddon } from '@xterm/addon-fit'
import { wsUrl } from '../api/client'

export type TermColorScheme = 'classic' | 'midnight' | 'auto'

const props = withDefaults(
  defineProps<{
    dark: boolean
    fontSize: number
    visible: boolean
    colorScheme?: TermColorScheme
  }>(),
  { colorScheme: 'classic' },
)

const emit = defineEmits<{
  (e: 'status', v: { state: 'connecting' | 'open' | 'closed' | 'error'; message?: string }): void
  (e: 'title', v: string): void
}>()

const hostEl = ref<HTMLDivElement | null>(null)
const measureEl = ref<HTMLDivElement | null>(null)

let term: Terminal | null = null
let fit: FitAddon | null = null
let ws: WebSocket | null = null
let ro: ResizeObserver | null = null
let heartbeat: number | null = null
let disposed = false
let userClosed = false
let dataSub: { dispose: () => void } | null = null
let resizeSub: { dispose: () => void } | null = null

const bgColor = computed(() => {
  if (props.colorScheme === 'classic') return '#111418'
  if (props.colorScheme === 'midnight') return '#0b1220'
  return props.dark ? '#0b1220' : '#ffffff'
})

function themeFor(scheme: TermColorScheme, dark: boolean) {
  if (scheme === 'classic') {
    return {
      background: '#111418',
      foreground: '#e6edf3',
      cursor: '#20a53a',
      cursorAccent: '#111418',
      selectionBackground: 'rgba(32,165,58,0.35)',
      black: '#1f2937',
      red: '#f87171',
      green: '#4ade80',
      yellow: '#facc15',
      blue: '#60a5fa',
      magenta: '#c084fc',
      cyan: '#22d3ee',
      white: '#e6edf3',
      brightBlack: '#6b7280',
      brightRed: '#fca5a5',
      brightGreen: '#86efac',
      brightYellow: '#fde047',
      brightBlue: '#93c5fd',
      brightMagenta: '#d8b4fe',
      brightCyan: '#67e8f9',
      brightWhite: '#ffffff',
    }
  }
  if (scheme === 'midnight' || dark) {
    return {
      background: '#0b1220',
      foreground: '#e2e8f0',
      cursor: '#60a5fa',
      cursorAccent: '#0b1220',
      selectionBackground: 'rgba(96,165,250,0.35)',
      black: '#0f172a',
      red: '#f87171',
      green: '#4ade80',
      yellow: '#facc15',
      blue: '#60a5fa',
      magenta: '#c084fc',
      cyan: '#22d3ee',
      white: '#e2e8f0',
      brightBlack: '#64748b',
      brightRed: '#fca5a5',
      brightGreen: '#86efac',
      brightYellow: '#fde047',
      brightBlue: '#93c5fd',
      brightMagenta: '#d8b4fe',
      brightCyan: '#67e8f9',
      brightWhite: '#f8fafc',
    }
  }
  return {
    background: '#ffffff',
    foreground: '#1f2937',
    cursor: '#20a53a',
    cursorAccent: '#ffffff',
    selectionBackground: 'rgba(32,165,58,0.22)',
    black: '#1f2937',
    red: '#dc2626',
    green: '#16a34a',
    yellow: '#ca8a04',
    blue: '#2563eb',
    magenta: '#9333ea',
    cyan: '#0891b2',
    white: '#e5e7eb',
    brightBlack: '#6b7280',
    brightRed: '#ef4444',
    brightGreen: '#22c55e',
    brightYellow: '#eab308',
    brightBlue: '#3b82f6',
    brightMagenta: '#a855f7',
    brightCyan: '#06b6d4',
    brightWhite: '#f9fafb',
  }
}

function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function doFit() {
  if (!fit || !term || !hostEl.value) return
  const r = hostEl.value.getBoundingClientRect()
  if (r.width < 10 || r.height < 10) return
  try {
    fit.fit()
  } catch {
    // 容器暂不可见
  }
}

function sendResize() {
  if (ws && ws.readyState === WebSocket.OPEN && term) {
    ws.send(JSON.stringify({ t: 'r', c: term.cols, r: term.rows }))
  }
}

function sendInput(data: string): boolean {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify({ t: 'i', d: data }))
    term?.focus()
    return true
  }
  return false
}

function connect() {
  if (!term) return
  if (ws) {
    try {
      ws.onmessage = null
      ws.onclose = null
      ws.onerror = null
      ws.onopen = null
      ws.close()
    } catch {
      // ignore
    }
    ws = null
  }
  userClosed = false
  emit('status', { state: 'connecting' })
  doFit()
  const url = wsUrl('/ws/terminal', { cols: term.cols || 120, rows: term.rows || 32 })
  const sock = new WebSocket(url)
  ws = sock
  sock.onopen = () => {
    if (disposed || ws !== sock) return
    emit('status', { state: 'open' })
    sendResize()
    doFit()
    sendResize()
  }
  sock.onmessage = (ev) => {
    if (ws !== sock || !term) return
    let msg: { t?: string; d?: string }
    try {
      msg = JSON.parse(String(ev.data))
    } catch {
      return
    }
    if (msg.t === 'o' && typeof msg.d === 'string') {
      term.write(decodeBase64(msg.d))
    } else if (msg.t === 'e' && typeof msg.d === 'string') {
      term.write('\r\n\x1b[31m' + msg.d + '\x1b[0m\r\n')
      emit('status', { state: 'error', message: msg.d })
    } else if (msg.t === 'x') {
      if (!userClosed) {
        term.write('\r\n\x1b[33m[终端会话已结束]\x1b[0m\r\n')
      }
      emit('status', { state: 'closed' })
    }
  }
  sock.onerror = () => {
    if (ws !== sock) return
    emit('status', { state: 'error', message: '连接失败，请检查面板服务或登录状态' })
  }
  sock.onclose = () => {
    if (ws !== sock) return
    ws = null
    if (heartbeat !== null) {
      window.clearInterval(heartbeat)
      heartbeat = null
    }
    emit('status', { state: 'closed' })
  }
  if (heartbeat !== null) window.clearInterval(heartbeat)
  heartbeat = window.setInterval(() => {
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: 'p' }))
  }, 25000)
}

function reconnect() {
  if (!term) return
  term.reset()
  connect()
}

function clearScreen() {
  if (term) term.clear()
}

function focus() {
  if (term) term.focus()
}

defineExpose({ reconnect, clearScreen, focus, fit: doFit, sendInput })

onMounted(async () => {
  const [{ Terminal: XTerm }, { FitAddon: XFitAddon }] = await Promise.all([
    import('@xterm/xterm'),
    import('@xterm/addon-fit'),
    import('@xterm/xterm/css/xterm.css'),
  ])
  if (disposed || !hostEl.value) return
  term = new XTerm({
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace",
    fontSize: props.fontSize,
    lineHeight: 1.25,
    cursorBlink: true,
    scrollback: 8000,
    allowTransparency: false,
    theme: themeFor(props.colorScheme, props.dark),
  })
  fit = new XFitAddon()
  term.loadAddon(fit)
  term.open(hostEl.value)
  dataSub = term.onData((d) => {
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: 'i', d }))
  })
  resizeSub = term.onResize(() => sendResize())
  ro = new ResizeObserver(() => doFit())
  ro.observe(hostEl.value)
  await nextTick()
  doFit()
  emit('title', '')
  connect()
})

watch(
  () => props.visible,
  async (v) => {
    if (!v) return
    await nextTick()
    doFit()
    sendResize()
    focus()
  },
)

watch(
  () => [props.colorScheme, props.dark] as const,
  ([scheme, dark]) => {
    if (term) term.options.theme = themeFor(scheme, dark)
  },
)

watch(
  () => props.fontSize,
  (v) => {
    if (!term) return
    term.options.fontSize = v
    doFit()
    sendResize()
  },
)

onBeforeUnmount(() => {
  disposed = true
  userClosed = true
  if (heartbeat !== null) window.clearInterval(heartbeat)
  if (ro) ro.disconnect()
  if (dataSub) dataSub.dispose()
  if (resizeSub) resizeSub.dispose()
  if (ws) {
    try {
      ws.close()
    } catch {
      // ignore
    }
    ws = null
  }
  if (term) {
    term.dispose()
    term = null
  }
  fit = null
})
</script>

<template>
  <div class="term-pane" :style="{ background: bgColor }">
    <div ref="hostEl" class="term-host"></div>
    <div ref="measureEl" style="display: none"></div>
  </div>
</template>

<style scoped>
.term-pane {
  width: 100%;
  height: 100%;
  padding: 6px 4px 4px 8px;
  overflow: hidden;
}
.term-host {
  width: 100%;
  height: 100%;
}
</style>

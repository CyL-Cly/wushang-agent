<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { NButton, NIcon, NTag, NTooltip } from 'naive-ui'
import { Maximize2, Minimize2, Plus, RefreshCw, RotateCcw, Trash2, X } from 'lucide-vue-next'
import TerminalPane from '../components/TerminalPane.vue'
import { useThemeStore } from '../stores/theme'

interface Tab {
  id: number
  title: string
  state: 'connecting' | 'open' | 'closed' | 'error'
  message?: string
}

const theme = useThemeStore()
const FONT_KEY = 'wushang.term.fontSize'
const fontSize = ref(Number(localStorage.getItem(FONT_KEY)) || 14)
let seq = 1
const tabs = ref<Tab[]>([{ id: seq, title: '终端 1', state: 'connecting' }])
const activeId = ref(seq)
const fullscreen = ref(false)
const wrapEl = ref<HTMLDivElement | null>(null)
const paneRefs = new Map<number, InstanceType<typeof TerminalPane>>()

const activeTab = computed(() => tabs.value.find((t) => t.id === activeId.value) || tabs.value[0])

const stateLabel: Record<string, string> = {
  connecting: '连接中',
  open: '已连接',
  closed: '已断开',
  error: '连接异常',
}
const stateType: Record<string, 'default' | 'info' | 'success' | 'warning' | 'error'> = {
  connecting: 'warning',
  open: 'success',
  closed: 'default',
  error: 'error',
}

function setPaneRef(id: number, el: unknown) {
  if (el) paneRefs.set(id, el as InstanceType<typeof TerminalPane>)
  else paneRefs.delete(id)
}

function addTab() {
  seq += 1
  tabs.value.push({ id: seq, title: `终端 ${seq}`, state: 'connecting' })
  activeId.value = seq
}

function closeTab(id: number) {
  if (tabs.value.length <= 1) return
  const idx = tabs.value.findIndex((t) => t.id === id)
  if (idx < 0) return
  tabs.value.splice(idx, 1)
  if (activeId.value === id) {
    const next = tabs.value[Math.min(idx, tabs.value.length - 1)]
    activeId.value = next.id
  }
}

function onStatus(id: number, s: { state: Tab['state']; message?: string }) {
  const t = tabs.value.find((x) => x.id === id)
  if (!t) return
  t.state = s.state
  t.message = s.message
}

function pane() {
  return paneRefs.get(activeId.value)
}

function reconnect() {
  pane()?.reconnect()
}

function clearScreen() {
  pane()?.clearScreen()
}

function changeFont(delta: number) {
  const next = Math.max(10, Math.min(28, fontSize.value + delta))
  fontSize.value = next
  try {
    localStorage.setItem(FONT_KEY, String(next))
  } catch {
    // ignore
  }
}

async function toggleFullscreen() {
  if (!wrapEl.value) return
  try {
    if (!document.fullscreenElement) await wrapEl.value.requestFullscreen()
    else await document.exitFullscreen()
  } catch {
    // ignore
  }
}

function onFsChange() {
  fullscreen.value = document.fullscreenElement === wrapEl.value
  nextTick(() => pane()?.fit())
}

onMounted(() => document.addEventListener('fullscreenchange', onFsChange))
onBeforeUnmount(() => document.removeEventListener('fullscreenchange', onFsChange))
</script>

<template>
  <div class="ws-page term-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">终端</h1>
        <div class="ws-muted term-sub">本机 Shell 终端，仅管理员可用；会话在面板服务重启或退出登录后自动失效</div>
      </div>
    </div>

    <div ref="wrapEl" class="ws-card term-wrap">
      <div class="term-tabs">
        <div class="term-tab-list">
          <div v-for="t in tabs" :key="t.id" class="term-tab" :class="{ active: t.id === activeId }" @click="activeId = t.id">
            <span class="term-dot" :class="t.state"></span>
            <span class="term-tab-title">{{ t.title }}</span>
            <button v-if="tabs.length > 1" class="term-tab-close" title="关闭标签" @click.stop="closeTab(t.id)">
              <n-icon :component="X" :size="13" />
            </button>
          </div>
          <n-button quaternary size="small" title="新建终端标签" @click="addTab">
            <template #icon><n-icon :component="Plus" /></template>
          </n-button>
        </div>
        <div class="term-tools">
          <n-tag size="small" :type="stateType[activeTab.state]" :bordered="false">{{ stateLabel[activeTab.state] || activeTab.state }}</n-tag>
          <n-button size="small" quaternary :title="'减小字号'" @click="changeFont(-1)">A-</n-button>
          <span class="ws-muted term-font">{{ fontSize }}px</span>
          <n-button size="small" quaternary title="增大字号" @click="changeFont(1)">A+</n-button>
          <n-button size="small" quaternary title="清屏" @click="clearScreen">
            <template #icon><n-icon :component="Trash2" /></template>
          </n-button>
          <n-button size="small" quaternary title="重新连接" @click="reconnect">
            <template #icon><n-icon :component="RotateCcw" /></template>
          </n-button>
          <n-tooltip trigger="hover">
            <template #trigger>
              <n-button size="small" quaternary :title="fullscreen ? '退出全屏' : '全屏'" @click="toggleFullscreen">
                <template #icon><n-icon :component="fullscreen ? Minimize2 : Maximize2" /></template>
              </n-button>
            </template>
            {{ fullscreen ? '退出全屏' : '全屏' }}
          </n-tooltip>
        </div>
      </div>

      <div v-if="activeTab.state === 'error' && activeTab.message" class="term-banner error">
        <n-icon :component="RefreshCw" :size="14" /> {{ activeTab.message }}
        <n-button size="tiny" secondary style="margin-left: 8px" @click="reconnect">重试</n-button>
      </div>
      <div v-else-if="activeTab.state === 'closed'" class="term-banner">
        连接已断开
        <n-button size="tiny" secondary style="margin-left: 8px" @click="reconnect">重新连接</n-button>
      </div>

      <div class="term-body">
        <div v-for="t in tabs" v-show="t.id === activeId" :key="t.id" class="term-pane-wrap">
          <TerminalPane
            :ref="(el) => setPaneRef(t.id, el)"
            :dark="theme.isDark"
            :font-size="fontSize"
            :visible="t.id === activeId"
            @status="(s) => onStatus(t.id, s)"
          />
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.term-page {
  display: flex;
  flex-direction: column;
  height: 100%;
  max-width: none;
}
.term-sub {
  font-size: 12px;
  margin-top: 4px;
}
.term-wrap {
  flex: 1;
  min-height: 420px;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.term-wrap:fullscreen {
  border-radius: 0;
  border: none;
}
.term-tabs {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 10px;
  border-bottom: 1px solid var(--ws-border);
  background: var(--ws-bg-soft);
  flex-wrap: wrap;
}
.term-tab-list {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
  min-width: 0;
}
.term-tab {
  display: flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 8px 0 10px;
  border-radius: 6px;
  cursor: pointer;
  font-size: 13px;
  color: var(--ws-text-2);
  border: 1px solid transparent;
  user-select: none;
}
.term-tab.active {
  background: var(--ws-bg-card);
  color: var(--ws-text);
  border-color: var(--ws-border);
}
.term-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #9ca3af;
  flex: none;
}
.term-dot.open {
  background: #22c55e;
}
.term-dot.connecting {
  background: #f59e0b;
}
.term-dot.error {
  background: #ef4444;
}
.term-tab-close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 18px;
  border: none;
  background: transparent;
  border-radius: 4px;
  cursor: pointer;
  color: inherit;
  padding: 0;
}
.term-tab-close:hover {
  background: rgba(148, 163, 184, 0.3);
}
.term-tools {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
}
.term-font {
  font-size: 12px;
  min-width: 34px;
  text-align: center;
}
.term-banner {
  padding: 6px 12px;
  font-size: 12px;
  display: flex;
  align-items: center;
  gap: 4px;
  background: var(--ws-bg-soft);
  border-bottom: 1px solid var(--ws-border);
  color: var(--ws-text-2);
}
.term-banner.error {
  color: #ef4444;
}
.term-body {
  flex: 1;
  min-height: 0;
  position: relative;
}
.term-pane-wrap {
  position: absolute;
  inset: 0;
}
</style>
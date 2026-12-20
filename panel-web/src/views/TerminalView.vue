<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { NButton, NCheckbox, NIcon, NInput, NSelect, NTag, NTooltip, useMessage } from 'naive-ui'
import { Command, Maximize2, Minimize2, Plus, RefreshCw, RotateCcw, Send, Trash2, X } from 'lucide-vue-next'
import TerminalPane, { type TermColorScheme } from '../components/TerminalPane.vue'
import { useThemeStore } from '../stores/theme'

interface Tab {
  id: number
  title: string
  state: 'connecting' | 'open' | 'closed' | 'error'
  message?: string
}

interface Snippet {
  id: string
  name: string
  cmd: string
  builtin?: boolean
}

const BUILTIN_SNIPPETS: Snippet[] = [
  { id: 'df', name: '查看磁盘空间', cmd: 'df -h', builtin: true },
  { id: 'free', name: '查看内存使用', cmd: 'free -h', builtin: true },
  { id: 'ports', name: '监听端口列表', cmd: 'ss -tulpn', builtin: true },
  { id: 'uptime', name: '系统负载与运行时间', cmd: 'uptime', builtin: true },
  { id: 'nginx-t', name: 'Nginx 语法测试', cmd: 'nginx -t', builtin: true },
  { id: 'docker-ps', name: 'Docker 容器列表', cmd: 'docker ps -a', builtin: true },
]

const theme = useThemeStore()
const message = useMessage()
const FONT_KEY = 'wushang.term.fontSize'
const SCHEME_KEY = 'wushang.term.scheme'
const SNIPPETS_KEY = 'wushang.term.snippets'

const fontSize = ref(Number(localStorage.getItem(FONT_KEY)) || 14)
const colorScheme = ref<TermColorScheme>(
  (['classic', 'midnight', 'auto'].includes(localStorage.getItem(SCHEME_KEY) || '')
    ? localStorage.getItem(SCHEME_KEY)
    : 'classic') as TermColorScheme,
)
const schemeOptions = [
  { label: '经典黑', value: 'classic' },
  { label: '极夜蓝', value: 'midnight' },
  { label: '跟随主题', value: 'auto' },
]

const showSnippets = ref(false)
const autoEnter = ref(true)
const customSnippets = ref<Snippet[]>(loadCustomSnippets())
const newSnip = reactive({ name: '', cmd: '' })

function loadCustomSnippets(): Snippet[] {
  try {
    const raw = localStorage.getItem(SNIPPETS_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed)
      ? parsed.filter((s) => s && typeof s.id === 'string' && typeof s.name === 'string' && typeof s.cmd === 'string')
      : []
  } catch {
    return []
  }
}

function saveCustomSnippets() {
  try {
    localStorage.setItem(SNIPPETS_KEY, JSON.stringify(customSnippets.value))
  } catch {
    // ignore
  }
}

const allSnippets = computed(() => [...BUILTIN_SNIPPETS, ...customSnippets.value])

function addSnippet() {
  const name = newSnip.name.trim()
  const cmd = newSnip.cmd.trim()
  if (!name || !cmd) {
    message.warning('请填写命令名称和内容')
    return
  }
  customSnippets.value.push({ id: `c_${Date.now()}`, name, cmd })
  saveCustomSnippets()
  newSnip.name = ''
  newSnip.cmd = ''
  message.success('已添加快捷命令')
}

function removeSnippet(id: string) {
  const idx = customSnippets.value.findIndex((s) => s.id === id)
  if (idx >= 0) {
    customSnippets.value.splice(idx, 1)
    saveCustomSnippets()
  }
}

function runSnippet(s: Snippet) {
  const ok = pane()?.sendInput(s.cmd + (autoEnter.value ? '\r' : ''))
  if (!ok) message.warning('当前终端未连接')
}

function onSchemeChange(v: TermColorScheme) {
  colorScheme.value = v
  try {
    localStorage.setItem(SCHEME_KEY, v)
  } catch {
    // ignore
  }
}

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

function toggleSnippets() {
  showSnippets.value = !showSnippets.value
  nextTick(() => pane()?.fit())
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
        <div class="ws-muted term-sub">仅管理员可使用本机 Shell。可用「快捷命令」发送常用命令，或打开<router-link class="ws-link" to="/files" target="_blank" rel="noopener">文件管理</router-link>。</div>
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
          <n-select
            :value="colorScheme"
            :options="schemeOptions"
            size="tiny"
            style="width: 94px"
            @update:value="onSchemeChange"
          />
          <n-button size="small" :type="showSnippets ? 'primary' : 'default'" :secondary="!showSnippets" @click="toggleSnippets">
            <template #icon><n-icon :component="Command" :size="14" /></template>
            快捷命令
          </n-button>
          <n-button size="small" quaternary :title="'减小字号'" @click="changeFont(-1)">A-</n-button>
          <span class="ws-muted term-font ws-num">{{ fontSize }}px</span>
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

      <div class="term-split">
        <div class="term-body">
          <div v-for="t in tabs" v-show="t.id === activeId" :key="t.id" class="term-pane-wrap">
            <TerminalPane
              :ref="(el) => setPaneRef(t.id, el)"
              :dark="theme.isDark"
              :font-size="fontSize"
              :color-scheme="colorScheme"
              :visible="t.id === activeId"
              @status="(s) => onStatus(t.id, s)"
            />
          </div>
        </div>

        <aside v-if="showSnippets" class="snip-panel">
          <div class="snip-head">
            <span class="snip-title">快捷命令库</span>
            <n-checkbox v-model:checked="autoEnter" size="small">自动回车</n-checkbox>
          </div>
          <div class="snip-list">
            <div v-for="s in allSnippets" :key="s.id" class="snip-item">
              <div class="snip-info" @click="runSnippet(s)">
                <div class="snip-name">{{ s.name }}</div>
                <div class="snip-cmd ws-mono ws-muted">{{ s.cmd }}</div>
              </div>
              <div class="snip-acts">
                <n-button size="tiny" quaternary title="发送到当前终端" @click="runSnippet(s)">
                  <template #icon><n-icon :component="Send" :size="12" /></template>
                </n-button>
                <n-button v-if="!s.builtin" size="tiny" quaternary type="error" title="删除" @click="removeSnippet(s.id)">
                  <template #icon><n-icon :component="Trash2" :size="12" /></template>
                </n-button>
              </div>
            </div>
          </div>
          <div class="snip-add">
            <n-input v-model:value="newSnip.name" size="small" placeholder="命令名称，如 重启 Nginx" />
            <n-input v-model:value="newSnip.cmd" size="small" placeholder="命令内容，如 systemctl reload nginx" class="ws-mono" @keyup.enter="addSnippet" />
            <n-button size="small" type="primary" block @click="addSnippet">添加快捷命令</n-button>
          </div>
        </aside>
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
  margin-top: 3px;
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
  height: 29px;
  padding: 0 8px 0 10px;
  border-radius: 6px;
  cursor: pointer;
  font-size: 12.5px;
  color: var(--ws-text-2);
  border: 1px solid transparent;
  user-select: none;
}
.term-tab.active {
  background: var(--ws-bg-card);
  color: var(--ws-text);
  border-color: var(--ws-border);
  font-weight: 600;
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
  width: 17px;
  height: 17px;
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
.term-split {
  flex: 1;
  min-height: 0;
  display: flex;
}
.term-body {
  flex: 1;
  min-width: 0;
  min-height: 0;
  position: relative;
}
.term-pane-wrap {
  position: absolute;
  inset: 0;
}
.snip-panel {
  width: 260px;
  flex: none;
  border-left: 1px solid var(--ws-border);
  background: var(--ws-bg-card);
  display: flex;
  flex-direction: column;
  min-height: 0;
}
.snip-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 9px 10px;
  border-bottom: 1px solid var(--ws-border);
}
.snip-title {
  font-size: 13px;
  font-weight: 600;
}
.snip-list {
  flex: 1;
  overflow-y: auto;
  padding: 8px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.snip-item {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 7px 8px;
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  background: var(--ws-bg-soft);
}
.snip-item:hover {
  border-color: var(--ws-primary);
}
.snip-info {
  flex: 1;
  min-width: 0;
  cursor: pointer;
}
.snip-name {
  font-size: 12.5px;
  font-weight: 500;
  line-height: 1.3;
}
.snip-cmd {
  font-size: 11px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  margin-top: 2px;
}
.snip-acts {
  display: flex;
  align-items: center;
  gap: 2px;
  flex: none;
}
.snip-add {
  padding: 8px;
  border-top: 1px solid var(--ws-border);
  display: flex;
  flex-direction: column;
  gap: 6px;
  background: var(--ws-bg-soft);
}
@media (max-width: 720px) {
  .term-split {
    flex-direction: column;
  }
  .snip-panel {
    width: 100%;
    max-height: 260px;
    border-left: none;
    border-top: 1px solid var(--ws-border);
  }
}
</style>

<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { NIcon, NInput, NModal } from 'naive-ui'
import { ArrowRight, Search } from 'lucide-vue-next'
import { flattenMenu } from '../router/menu'

export interface PaletteAction {
  id: string
  title: string
  subtitle?: string
  keywords?: string
  run: () => void | Promise<void>
}

const props = defineProps<{ show: boolean; actions: PaletteAction[] }>()
const emit = defineEmits<{ (e: 'update:show', v: boolean): void }>()

const router = useRouter()
const query = ref('')
const active = ref(0)
const inputRef = ref<InstanceType<typeof NInput> | null>(null)
const listRef = ref<HTMLDivElement | null>(null)

interface Entry {
  title: string
  subtitle: string
  keywords?: string
  path?: string
  action?: () => void | Promise<void>
}

const allEntries = computed<Entry[]>(() => {
  const pages: Entry[] = flattenMenu().map((e) => ({
    ...e,
    subtitle: e.subtitle === '页面' ? '页面' : '页面 · ' + e.subtitle,
    action: e.path
      ? () => {
          void router.push(e.path as string)
        }
      : undefined,
  }))
  const acts: Entry[] = props.actions.map((a) => ({
    title: a.title,
    subtitle: a.subtitle || '操作',
    keywords: a.keywords,
    action: a.run,
  }))
  return [...pages, ...acts]
})

const filtered = computed<Entry[]>(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return allEntries.value
  const terms = q.split(/\s+/)
  return allEntries.value.filter((e) => {
    const hay = `${e.title} ${e.subtitle} ${e.keywords || ''} ${e.path || ''}`.toLowerCase()
    return terms.every((t) => hay.includes(t))
  })
})

watch(filtered, () => {
  active.value = 0
})

watch(active, async (idx) => {
  await nextTick()
  const el = listRef.value?.children[idx] as HTMLElement | undefined
  el?.scrollIntoView({ block: 'nearest' })
})

watch(
  () => props.show,
  async (v) => {
    if (v) {
      query.value = ''
      active.value = 0
      await nextTick()
      const inp = inputRef.value
      if (inp && typeof inp.focus === 'function') inp.focus()
    }
  },
)

function close() {
  emit('update:show', false)
}

async function choose(i: number) {
  const item = filtered.value[i]
  if (!item) return
  close()
  if (item.action) await item.action()
  else if (item.path) await router.push(item.path)
}

function onKeydown(e: KeyboardEvent) {
  if (e.key === 'ArrowDown') {
    e.preventDefault()
    if (filtered.value.length) active.value = (active.value + 1) % filtered.value.length
  } else if (e.key === 'ArrowUp') {
    e.preventDefault()
    if (filtered.value.length) active.value = (active.value - 1 + filtered.value.length) % filtered.value.length
  } else if (e.key === 'Enter') {
    e.preventDefault()
    void choose(active.value)
  } else if (e.key === 'Escape') {
    e.preventDefault()
    close()
  }
}
</script>

<template>
  <n-modal :show="show" preset="card" :bordered="false" :style="{ width: 'min(620px, 94vw)', padding: '0' }" content-style="padding: 0" :closable="false" @update:show="emit('update:show', $event)" @keydown="onKeydown">
    <div class="pal-head">
      <n-input ref="inputRef" v-model:value="query" size="large" placeholder="搜索页面、常用目录或操作…" clearable :bordered="false" @keydown="onKeydown">
        <template #prefix>
          <n-icon :component="Search" />
        </template>
      </n-input>
    </div>
    <div ref="listRef" class="pal-list">
      <div v-if="filtered.length === 0" class="pal-empty ws-muted">没有匹配的结果</div>
      <div
        v-for="(item, i) in filtered"
        :key="item.title + i"
        class="pal-item"
        :class="{ active: i === active }"
        @mouseenter="active = i"
        @click="choose(i)"
      >
        <div class="pal-item-main">
          <div class="pal-item-title">{{ item.title }}</div>
          <div class="pal-item-sub ws-muted">{{ item.subtitle }}</div>
        </div>
        <n-icon :component="ArrowRight" :size="15" class="pal-arrow" />
      </div>
    </div>
    <div class="pal-foot ws-muted">
      <span><kbd>↑</kbd><kbd>↓</kbd> 选择</span>
      <span><kbd>Enter</kbd> 打开</span>
      <span><kbd>Esc</kbd> 关闭</span>
    </div>
  </n-modal>
</template>

<style scoped>
.pal-head {
  padding: 10px 12px;
  border-bottom: 1px solid var(--ws-border);
}
.pal-list {
  max-height: min(420px, 60vh);
  overflow-y: auto;
  padding: 8px;
}
.pal-empty {
  padding: 36px 0;
  text-align: center;
  font-size: 13px;
}
.pal-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 12px;
  border-radius: 6px;
  cursor: pointer;
  transition: background 0.1s;
}
.pal-item.active {
  background: var(--ws-primary-soft);
}
.pal-item.active .pal-item-title,
.pal-item.active .pal-arrow {
  color: var(--ws-primary);
}
.pal-arrow {
  color: var(--ws-text-2);
  flex: none;
}
.pal-item-title {
  font-weight: 500;
  font-size: 13.5px;
}
.pal-item-sub {
  font-size: 11.5px;
}
.pal-foot {
  display: flex;
  gap: 16px;
  padding: 8px 16px;
  font-size: 12px;
  border-top: 1px solid var(--ws-border);
  background: var(--ws-bg-soft);
}
.pal-foot kbd {
  display: inline-block;
  min-width: 18px;
  padding: 0 4px;
  margin-right: 4px;
  font-size: 11px;
  line-height: 18px;
  text-align: center;
  border: 1px solid var(--ws-border);
  border-radius: 4px;
  background: var(--ws-bg-card);
  font-family: inherit;
}
</style>

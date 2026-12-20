<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import {
  NAlert,
  NBreadcrumb,
  NBreadcrumbItem,
  NButton,
  NCard,
  NCheckbox,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NDropdown,
  NForm,
  NFormItem,
  NIcon,
  NInput,
  NModal,
  NPopconfirm,
  NProgress,
  NSelect,
  NSpace,
  NTag,
  useMessage,
  type DataTableColumns,
  type DropdownOption,
} from 'naive-ui'
import {
  Archive,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  ClipboardPaste,
  Copy,
  Download,
  File as FileIcon,
  FileCode,
  FileImage,
  FilePlus,
  FileText,
  Folder,
  FolderPlus,
  KeyRound,
  Link2,
  Maximize2,
  Minimize2,
  Pencil,
  RefreshCw,
  Scissors,
  Search,
  Star,
  Trash2,
  Undo2,
  Upload,
  WrapText,
  X,
} from 'lucide-vue-next'
import { fileApi, type FileEntry } from '../../api/modules'
import { errorMessage, formatBytes, formatTime } from '../../api/client'
import { useThemeStore } from '../../stores/theme'
import CodeEditor from '../../components/CodeEditor.vue'

const message = useMessage()
const theme = useThemeStore()
const route = useRoute()

const BOOKMARK_KEY = 'wushang.files.bookmarks'
const BUILTIN_BOOKMARKS = [
  { label: '网站目录', path: '/www/wwwroot' },
  { label: '服务目录', path: '/www/server' },
  { label: '系统配置', path: '/etc' },
  { label: '日志目录', path: '/var/log' },
  { label: 'Root', path: '/root' },
  { label: 'Temp', path: '/tmp' },
]

interface Bookmark {
  label: string
  path: string
}

function loadBookmarks(): Bookmark[] {
  try {
    const raw = localStorage.getItem(BOOKMARK_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed)
      ? parsed.filter((b) => b && typeof b.path === 'string' && typeof b.label === 'string')
      : []
  } catch {
    return []
  }
}

const bookmarks = ref<Bookmark[]>(loadBookmarks())
const isBookmarked = computed(() => bookmarks.value.some((b) => b.path === path.value))

function saveBookmarks() {
  try {
    localStorage.setItem(BOOKMARK_KEY, JSON.stringify(bookmarks.value))
  } catch {
    // ignore
  }
}

function toggleBookmark() {
  const cur = path.value
  const idx = bookmarks.value.findIndex((b) => b.path === cur)
  if (idx >= 0) {
    bookmarks.value.splice(idx, 1)
    saveBookmarks()
    message.info('已移除收藏')
  } else {
    const label = cur === '/' ? '/' : cur.split('/').filter(Boolean).pop() || cur
    bookmarks.value.push({ label, path: cur })
    saveBookmarks()
    message.success('已收藏当前目录')
  }
}

function removeBookmark(p: string) {
  const idx = bookmarks.value.findIndex((b) => b.path === p)
  if (idx >= 0) {
    bookmarks.value.splice(idx, 1)
    saveBookmarks()
  }
}

const initialPath = typeof route.query.path === 'string' && route.query.path.trim() ? route.query.path.trim() : '/www/wwwroot'
const path = ref(initialPath)
const pathInput = ref(initialPath)
const entries = ref<FileEntry[]>([])
const parent = ref('/')
const usage = ref<Record<string, any>>({})
const loading = ref(false)
const showHidden = ref(false)
const checked = ref<string[]>([])
const searchMode = ref(false)
const keyword = ref('')
const fileInput = ref<HTMLInputElement | null>(null)

// 历史导航栈
const history = ref<string[]>([])
const historyIdx = ref(-1)
const canGoBack = computed(() => historyIdx.value > 0)
const canGoForward = computed(() => historyIdx.value >= 0 && historyIdx.value < history.value.length - 1)

function pushHistory(target: string) {
  if (history.value[historyIdx.value] === target) return
  history.value = history.value.slice(0, historyIdx.value + 1)
  history.value.push(target)
  historyIdx.value = history.value.length - 1
}

function goBack() {
  if (!canGoBack.value) return
  historyIdx.value--
  void load(history.value[historyIdx.value], false)
}

function goForward() {
  if (!canGoForward.value) return
  historyIdx.value++
  void load(history.value[historyIdx.value], false)
}

const clipboard = reactive({ mode: '' as '' | 'copy' | 'cut', paths: [] as string[] })

const visible = computed(() => {
  const list = entries.value.filter((e) => showHidden.value || !e.name.startsWith('.'))
  // 默认目录置顶
  return [...list].sort((a, b) => {
    if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1
    return a.name.localeCompare(b.name)
  })
})

const crumbs = computed(() => {
  const parts = path.value.split('/').filter(Boolean)
  const out = [{ label: '/', path: '/' }]
  let acc = ''
  for (const p of parts) {
    acc += '/' + p
    out.push({ label: p, path: acc })
  }
  return out
})

const usagePct = computed(() => {
  const total = Number(usage.value.total || 0)
  const avail = Number(usage.value.avail || 0)
  if (!total) return 0
  return Math.max(0, Math.min(100, ((total - avail) * 100) / total))
})

async function load(target = path.value, recordHistory = true) {
  loading.value = true
  searchMode.value = false
  try {
    const r = await fileApi.list(target)
    path.value = r.path
    pathInput.value = r.path
    parent.value = r.parent
    entries.value = r.entries
    usage.value = r.usage || {}
    checked.value = []
    if (recordHistory) pushHistory(r.path)
  } catch (e) {
    message.error('读取目录失败：' + errorMessage(e))
  } finally {
    loading.value = false
  }
}

watch(
  () => route.query.path,
  (q) => {
    if (typeof q === 'string' && q.trim() && q.trim() !== path.value) {
      void load(q.trim())
    }
  },
)

function open(row: FileEntry) {
  if (row.is_dir) void load(row.path)
  else void edit(row)
}

async function search(q: string) {
  if (!q.trim()) {
    await load()
    return
  }
  loading.value = true
  try {
    const r = await fileApi.search(path.value, q.trim())
    entries.value = r.items
    searchMode.value = true
    checked.value = []
  } catch (e) {
    message.error('搜索失败：' + errorMessage(e))
  } finally {
    loading.value = false
  }
}

// ------------------------- 右键菜单 -------------------------
const ctx = reactive({
  show: false,
  x: 0,
  y: 0,
  row: null as FileEntry | null,
})

const isArchive = (name: string) => /\.(zip|tar\.gz|tgz|tar|gz)$/i.test(name)

const ctxOptions = computed<DropdownOption[]>(() => {
  const row = ctx.row
  if (!row) return []
  const opts: DropdownOption[] = [
    { label: row.is_dir ? '打开目录' : '编辑文件', key: 'open' },
  ]
  if (!row.is_dir) opts.push({ label: '下载', key: 'download' })
  opts.push(
    { type: 'divider', key: 'd1' },
    { label: '复制', key: 'copy' },
    { label: '剪切', key: 'cut' },
    { label: '重命名', key: 'rename' },
    { label: '修改权限', key: 'chmod' },
    { label: '压缩', key: 'compress' },
  )
  if (isArchive(row.name)) opts.push({ label: '解压', key: 'decompress' })
  opts.push(
    { label: '复制完整路径', key: 'copypath' },
    { type: 'divider', key: 'd2' },
    { label: '移入回收站', key: 'delete' },
  )
  return opts
})

async function onCtxSelect(key: string) {
  const row = ctx.row
  ctx.show = false
  if (!row) return
  if (key === 'open') {
    open(row)
  } else if (key === 'download') {
    download(row)
  } else if (key === 'copy' || key === 'cut') {
    clipboard.mode = key
    clipboard.paths = [row.path]
    message.info(key === 'copy' ? `已复制 ${row.name}` : `已剪切 ${row.name}`)
  } else if (key === 'rename') {
    renamer.path = row.path
    renamer.name = row.name
    renamer.show = true
  } else if (key === 'chmod') {
    openChmod(row)
  } else if (key === 'compress') {
    checked.value = [row.path]
    archiver.show = true
  } else if (key === 'decompress') {
    await decompress(row)
  } else if (key === 'copypath') {
    try {
      await navigator.clipboard.writeText(row.path)
      message.success('已复制路径')
    } catch {
      message.info(row.path)
    }
  } else if (key === 'delete') {
    try {
      await fileApi.remove([row.path], false)
      message.success('已移入回收站')
      await load()
    } catch (e) {
      message.error('删除失败：' + errorMessage(e))
    }
  }
}

function rowProps(row: FileEntry) {
  return {
    onDblclick: () => open(row),
    onContextmenu: (e: MouseEvent) => {
      e.preventDefault()
      ctx.row = row
      ctx.x = e.clientX
      ctx.y = e.clientY
      ctx.show = true
    },
  }
}

// ------------------------- 编辑 -------------------------

const editor = reactive({
  show: false,
  path: '',
  content: '',
  original: '',
  perm: '',
  saving: false,
  language: 'plaintext',
  fullscreen: false,
})

const editorDirty = computed(() => editor.content !== editor.original)

function languageOf(name: string): string {
  const ext = name.split('.').pop()?.toLowerCase() || ''
  const map: Record<string, string> = {
    js: 'javascript',
    ts: 'typescript',
    json: 'json',
    html: 'html',
    css: 'css',
    scss: 'scss',
    md: 'markdown',
    sh: 'shell',
    bash: 'shell',
    py: 'python',
    go: 'go',
    java: 'java',
    c: 'c',
    cpp: 'cpp',
    h: 'cpp',
    php: 'php',
    yml: 'yaml',
    yaml: 'yaml',
    xml: 'xml',
    sql: 'sql',
    conf: 'ini',
    ini: 'ini',
    vue: 'html',
  }
  return map[ext] || 'plaintext'
}

async function edit(row: FileEntry) {
  try {
    const r = await fileApi.read(row.path)
    editor.path = r.path
    editor.content = r.content
    editor.original = r.content
    editor.perm = r.perm
    editor.language = languageOf(row.name)
    editor.fullscreen = false
    editor.show = true
  } catch (e) {
    message.error('打开失败：' + errorMessage(e))
  }
}

async function saveFile(closeAfter = false) {
  editor.saving = true
  try {
    await fileApi.write(editor.path, editor.content)
    editor.original = editor.content
    message.success('已保存')
    if (closeAfter) editor.show = false
    await load()
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    editor.saving = false
  }
}

// ------------------------- 新建 / 重命名 / 权限 -------------------------

const creator = reactive({ show: false, type: 'file' as 'file' | 'dir', name: '' })
const renamer = reactive({ show: false, path: '', name: '' })
const perms = reactive({ show: false, path: '', mode: '644' })

const PERM_GROUPS = [
  { key: 'owner', label: '所有者', shift: 6 },
  { key: 'group', label: '用户组', shift: 3 },
  { key: 'other', label: '公共', shift: 0 },
]
const PERM_BITS = [
  { bit: 4, label: '读取 (4)' },
  { bit: 2, label: '写入 (2)' },
  { bit: 1, label: '执行 (1)' },
]
const PERM_PRESETS = ['644', '755', '600', '777']

function parseModeValue(str: string): number {
  const clean = str.trim().replace(/^0+/, '') || '0'
  const val = parseInt(clean, 8)
  return Number.isNaN(val) ? 0 : val & 0o777
}

function hasPermBit(shift: number, bit: number): boolean {
  const digit = (parseModeValue(perms.mode) >> shift) & 7
  return (digit & bit) !== 0
}

function setPermBit(shift: number, bit: number, checked: boolean) {
  let val = parseModeValue(perms.mode)
  const mask = bit << shift
  if (checked) val |= mask
  else val &= ~mask
  perms.mode = val.toString(8).padStart(3, '0')
}

function openChmod(row: FileEntry) {
  perms.path = row.path
  perms.mode = (row.mode & 0o777).toString(8).padStart(3, '0')
  perms.show = true
}

async function submitCreate() {
  if (!creator.name.trim()) return
  try {
    await fileApi.create(path.value.replace(/\/$/, '') + '/' + creator.name.trim(), creator.type)
    message.success('已创建')
    creator.show = false
    creator.name = ''
    await load()
  } catch (e) {
    message.error('创建失败：' + errorMessage(e))
  }
}

async function submitRename() {
  try {
    await fileApi.rename(renamer.path, renamer.name.trim())
    message.success('已重命名')
    renamer.show = false
    await load()
  } catch (e) {
    message.error('重命名失败：' + errorMessage(e))
  }
}

async function submitChmod() {
  try {
    await fileApi.chmod(perms.path, perms.mode.trim())
    message.success('权限已修改')
    perms.show = false
    await load()
  } catch (e) {
    message.error('修改失败：' + errorMessage(e))
  }
}

// ------------------------- 上传（含拖拽上传与进度条） / 下载 / 压缩 -------------------------

const uploadState = reactive({
  dragging: false,
  uploading: false,
  currentName: '',
  done: 0,
  total: 0,
})
let dragCounter = 0

async function uploadFiles(files: File[]) {
  if (!files.length) return
  uploadState.uploading = true
  uploadState.done = 0
  uploadState.total = files.length
  let ok = 0
  try {
    for (const f of files) {
      uploadState.currentName = f.name
      try {
        await fileApi.upload(path.value, f, true)
        ok++
      } catch (err) {
        message.error(`${f.name} 上传失败：${errorMessage(err)}`)
      }
      uploadState.done++
    }
    if (ok) message.success(`已上传 ${ok} 个文件`)
    await load()
  } finally {
    uploadState.uploading = false
    uploadState.currentName = ''
  }
}

async function onUpload(e: Event) {
  const input = e.target as HTMLInputElement
  const files = Array.from(input.files || [])
  input.value = ''
  await uploadFiles(files)
}

function onDragEnter(e: DragEvent) {
  if (!e.dataTransfer?.types.includes('Files')) return
  dragCounter++
  uploadState.dragging = true
}

function onDragOver(e: DragEvent) {
  if (!e.dataTransfer?.types.includes('Files')) return
  e.preventDefault()
}

function onDragLeave() {
  dragCounter = Math.max(0, dragCounter - 1)
  if (dragCounter === 0) uploadState.dragging = false
}

async function onDrop(e: DragEvent) {
  e.preventDefault()
  dragCounter = 0
  uploadState.dragging = false
  const files = Array.from(e.dataTransfer?.files || [])
  if (files.length) await uploadFiles(files)
}

function download(row: FileEntry) {
  window.open(fileApi.downloadUrl(row.path), '_blank')
}

const archiver = reactive({ show: false, format: 'zip', busy: false })

async function compress() {
  if (!checked.value.length) return
  archiver.busy = true
  try {
    const r = await fileApi.compress(checked.value, archiver.format as 'zip' | 'tar.gz')
    message.success(`已压缩到 ${r.target}`)
    archiver.show = false
    await load()
  } catch (e) {
    message.error('压缩失败：' + errorMessage(e))
  } finally {
    archiver.busy = false
  }
}

async function decompress(row: FileEntry) {
  try {
    const r = await fileApi.decompress(row.path)
    message.success(`已解压到 ${r.target}`)
    await load()
  } catch (e) {
    message.error('解压失败：' + errorMessage(e))
  }
}

// ------------------------- 复制 / 剪切 / 粘贴 / 删除 -------------------------

function copySelection(mode: 'copy' | 'cut') {
  if (!checked.value.length) {
    message.warning('请先选择文件')
    return
  }
  clipboard.mode = mode
  clipboard.paths = [...checked.value]
  message.info(mode === 'copy' ? `已复制 ${checked.value.length} 项` : `已剪切 ${checked.value.length} 项`)
}

function clearClipboard() {
  clipboard.mode = ''
  clipboard.paths = []
}

async function paste() {
  if (!clipboard.paths.length) return
  try {
    if (clipboard.mode === 'cut') await fileApi.move(path.value, clipboard.paths)
    else await fileApi.copy(path.value, clipboard.paths)
    message.success('粘贴完成')
    clearClipboard()
    await load()
  } catch (e) {
    message.error('粘贴失败：' + errorMessage(e))
  }
}

async function removeSelected(permanent: boolean) {
  if (!checked.value.length) return
  try {
    await fileApi.remove(checked.value, permanent)
    message.success(permanent ? '已彻底删除' : '已移入回收站')
    await load()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

// ------------------------- 回收站 -------------------------

const trash = reactive({ show: false, rows: [] as any[], loading: false })

async function openTrash() {
  trash.show = true
  trash.loading = true
  try {
    trash.rows = await fileApi.trash()
  } catch (e) {
    message.error('读取回收站失败：' + errorMessage(e))
  } finally {
    trash.loading = false
  }
}

async function restore(id: string) {
  try {
    await fileApi.restore([id])
    message.success('已恢复')
    await openTrash()
    await load()
  } catch (e) {
    message.error('恢复失败：' + errorMessage(e))
  }
}

async function deleteTrashItem(id: string) {
  try {
    await fileApi.deleteTrash(id)
    await openTrash()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

async function emptyTrash() {
  try {
    await fileApi.emptyTrash()
    message.success('回收站已清空')
    await openTrash()
  } catch (e) {
    message.error('清空失败：' + errorMessage(e))
  }
}

function fileIconMeta(row: FileEntry): { comp: unknown; cls: string } {
  if (row.is_dir) return { comp: Folder, cls: 'icon-dir' }
  if (row.is_link) return { comp: Link2, cls: 'icon-link' }
  const ext = row.name.split('.').pop()?.toLowerCase() || ''
  if (['js', 'ts', 'vue', 'py', 'go', 'java', 'c', 'cpp', 'h', 'php', 'sh', 'bash', 'sql', 'json', 'html', 'css', 'scss'].includes(ext)) {
    return { comp: FileCode, cls: 'icon-code' }
  }
  if (['conf', 'ini', 'yaml', 'yml', 'toml', 'xml', 'env'].includes(ext)) {
    return { comp: FileText, cls: 'icon-conf' }
  }
  if (['zip', 'gz', 'tgz', 'tar', 'bz2', 'xz', '7z', 'rar'].includes(ext)) {
    return { comp: Archive, cls: 'icon-archive' }
  }
  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico'].includes(ext)) {
    return { comp: FileImage, cls: 'icon-image' }
  }
  return { comp: FileIcon, cls: 'icon-file' }
}

const columns = computed<DataTableColumns<FileEntry>>(() => [
  { type: 'selection' },
  {
    title: '名称',
    key: 'name',
    minWidth: 260,
    sorter: (a, b) => {
      if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1
      return a.name.localeCompare(b.name)
    },
    render: (row) => {
      const icon = fileIconMeta(row)
      return h(
        'div',
        { class: 'file-name', onClick: () => open(row) },
        [
          h(icon.comp as never, { size: 15, class: icon.cls }),
          h('span', { class: row.is_dir ? 'name-dir' : '' }, row.name),
        ],
      )
    },
  },
  {
    title: '大小',
    key: 'size',
    width: 110,
    sorter: (a, b) => (a.size || 0) - (b.size || 0),
    render: (row) => (row.is_dir ? '-' : h('span', { class: 'ws-num' }, formatBytes(row.size))),
  },
  {
    title: '权限',
    key: 'perm',
    width: 110,
    render: (row) =>
      h(
        'button',
        {
          class: 'perm-btn ws-mono',
          title: '点击修改权限',
          onClick: (e: MouseEvent) => {
            e.stopPropagation()
            openChmod(row)
          },
        },
        row.perm,
      ),
  },
  { title: '所有者', key: 'owner', width: 120, render: (row) => `${row.owner}:${row.group}` },
  {
    title: '修改时间',
    key: 'mtime',
    width: 165,
    sorter: (a, b) => (a.mtime || 0) - (b.mtime || 0),
    render: (row) => h('span', { class: 'ws-num' }, formatTime(row.mtime)),
  },
  {
    title: '操作',
    key: 'actions',
    width: 280,
    render: (row) =>
      h(
        NSpace,
        { size: 4, wrap: false },
        {
          default: () => [
            row.is_dir
              ? null
              : h(NButton, { size: 'tiny', quaternary: true, onClick: () => edit(row) }, { icon: () => h(Pencil, { size: 13 }), default: () => '编辑' }),
            row.is_dir
              ? null
              : h(NButton, { size: 'tiny', quaternary: true, onClick: () => download(row) }, { icon: () => h(Download, { size: 13 }), default: () => '下载' }),
            h(
              NButton,
              {
                size: 'tiny',
                quaternary: true,
                onClick: () => {
                  renamer.path = row.path
                  renamer.name = row.name
                  renamer.show = true
                },
              },
              { default: () => '重命名' },
            ),
            h(
              NButton,
              {
                size: 'tiny',
                quaternary: true,
                onClick: () => openChmod(row),
              },
              { icon: () => h(KeyRound, { size: 13 }), default: () => '权限' },
            ),
            isArchive(row.name)
              ? h(NButton, { size: 'tiny', quaternary: true, onClick: () => decompress(row) }, { icon: () => h(Archive, { size: 13 }), default: () => '解压' })
              : null,
          ],
        },
      ),
  },
])

onMounted(() => load(initialPath))
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">文件管理</h1>
        <div class="ws-muted head-sub">
          右键打开快捷菜单。删除默认移入回收站，编辑保存保留原文件权限。<router-link class="ws-link" to="/terminal" target="_blank" rel="noopener">打开终端</router-link>
          <span v-if="usage.total" class="usage-inline">
            <span>分区可用 {{ formatBytes(usage.avail) }} / {{ formatBytes(usage.total) }}</span>
            <n-progress
              type="line"
              :percentage="usagePct"
              :height="6"
              :show-indicator="false"
              :color="usagePct >= 90 ? '#ef4444' : usagePct >= 75 ? '#f59e0b' : 'var(--ws-primary)'"
              style="width: 84px; display: inline-block; vertical-align: middle; margin-left: 6px"
            />
          </span>
        </div>
      </div>
      <n-space :size="8">
        <n-button secondary @click="load()">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button secondary @click="openTrash">
          <template #icon><Trash2 :size="15" /></template>
          回收站
        </n-button>
      </n-space>
    </div>

    <div
      class="drop-host"
      @dragenter="onDragEnter"
      @dragover="onDragOver"
      @dragleave="onDragLeave"
      @drop="onDrop"
    >
      <div v-if="uploadState.dragging" class="drop-overlay">
        <n-icon :component="Upload" :size="36" />
        <div class="drop-title">释放文件以上传到 {{ path }}</div>
      </div>

      <n-card :bordered="true" content-style="padding: 12px">
        <!-- 常用目录与收藏条 -->
        <div class="bookmark-bar">
          <span class="ws-muted bm-label">常用：</span>
          <button
            v-for="b in BUILTIN_BOOKMARKS"
            :key="b.path"
            class="bm-chip"
            :class="{ active: path === b.path }"
            :title="b.path"
            @click="load(b.path)"
          >
            {{ b.label }}
          </button>
          <span v-if="bookmarks.length" class="bm-sep" />
          <div v-for="b in bookmarks" :key="b.path" class="bm-chip custom" :class="{ active: path === b.path }">
            <span :title="b.path" @click="load(b.path)">{{ b.label }}</span>
            <button class="bm-del" title="移除收藏" @click.stop="removeBookmark(b.path)">
              <n-icon :component="X" :size="11" />
            </button>
          </div>
          <button class="bm-star" :class="{ starred: isBookmarked }" :title="isBookmarked ? '取消收藏当前目录' : '收藏当前目录'" @click="toggleBookmark">
            <n-icon :component="Star" :size="13" />
            <span>{{ isBookmarked ? '已收藏' : '收藏' }}</span>
          </button>
        </div>

        <!-- 路径导航栏 -->
        <div class="path-bar">
          <n-space :size="4" :wrap="false">
            <n-button size="small" secondary :disabled="!canGoBack" title="后退" @click="goBack">
              <template #icon><ArrowLeft :size="14" /></template>
            </n-button>
            <n-button size="small" secondary :disabled="!canGoForward" title="前进" @click="goForward">
              <template #icon><ArrowRight :size="14" /></template>
            </n-button>
            <n-button size="small" secondary title="上级目录" @click="load(parent)">
              <template #icon><ArrowUp :size="14" /></template>
            </n-button>
          </n-space>

          <n-breadcrumb class="crumb-wrap">
            <n-breadcrumb-item v-for="c in crumbs" :key="c.path" @click="load(c.path)">{{ c.label }}</n-breadcrumb-item>
          </n-breadcrumb>

          <n-input
            v-model:value="pathInput"
            size="small"
            style="width: 240px"
            placeholder="输入路径后回车"
            @keyup.enter="load(pathInput)"
          />
          <n-input
            v-model:value="keyword"
            size="small"
            style="width: 200px"
            placeholder="搜索文件名"
            clearable
            @keyup.enter="search(keyword)"
          >
            <template #prefix><n-icon :component="Search" :size="13" /></template>
          </n-input>
          <n-checkbox v-model:checked="showHidden">隐藏文件</n-checkbox>
        </div>

        <!-- 操作工具栏 -->
        <div class="toolbar">
          <n-space :size="6" wrap>
            <n-button size="small" type="primary" @click="fileInput?.click()">
              <template #icon><Upload :size="14" /></template>
              上传
            </n-button>
            <n-button size="small" secondary @click="((creator.type = 'file'), (creator.name = ''), (creator.show = true))">
              <template #icon><FilePlus :size="14" /></template>
              新建文件
            </n-button>
            <n-button size="small" secondary @click="((creator.type = 'dir'), (creator.name = ''), (creator.show = true))">
              <template #icon><FolderPlus :size="14" /></template>
              新建目录
            </n-button>
            <input ref="fileInput" type="file" multiple style="display: none" @change="onUpload" />
          </n-space>

          <n-space :size="4" wrap>
            <n-button size="small" quaternary :disabled="!checked.length" @click="copySelection('copy')">
              <template #icon><Copy :size="14" /></template>
              复制
            </n-button>
            <n-button size="small" quaternary :disabled="!checked.length" @click="copySelection('cut')">
              <template #icon><Scissors :size="14" /></template>
              剪切
            </n-button>
            <n-button size="small" quaternary :disabled="!clipboard.paths.length" @click="paste">
              <template #icon><ClipboardPaste :size="14" /></template>
              粘贴（{{ clipboard.paths.length }}）
            </n-button>
            <n-button size="small" quaternary :disabled="!checked.length" @click="archiver.show = true">
              <template #icon><Archive :size="14" /></template>
              压缩
            </n-button>
            <n-popconfirm :disabled="!checked.length" @positive-click="removeSelected(false)">
              <template #trigger>
                <n-button size="small" quaternary type="error" :disabled="!checked.length">
                  <template #icon><Trash2 :size="14" /></template>
                  删除
                </n-button>
              </template>
              将选中的 {{ checked.length }} 项移入回收站？
            </n-popconfirm>
          </n-space>
        </div>

        <!-- 上传进度条 -->
        <div v-if="uploadState.uploading" class="upload-bar">
          <span class="upload-text">正在上传 ({{ uploadState.done }}/{{ uploadState.total }})：{{ uploadState.currentName }}</span>
          <n-progress
            type="line"
            :percentage="uploadState.total ? Math.round((uploadState.done * 100) / uploadState.total) : 0"
            :height="6"
            :show-indicator="false"
            style="flex: 1; min-width: 120px"
          />
        </div>

        <!-- 批量选择 / 剪贴板提示条 -->
        <div v-if="checked.length || clipboard.paths.length" class="state-bar">
          <n-tag v-if="checked.length" size="small" type="info" :bordered="false">已选择 {{ checked.length }} 项</n-tag>
          <div v-if="clipboard.paths.length" class="clip-hint">
            <n-tag size="small" type="warning" :bordered="false">
              剪贴板：{{ clipboard.mode === 'cut' ? '剪切' : '复制' }} {{ clipboard.paths.length }} 项
            </n-tag>
            <n-button size="tiny" quaternary @click="clearClipboard">清空剪贴板</n-button>
          </div>
        </div>

        <n-alert v-if="searchMode" type="info" :show-icon="true" style="margin-top: 10px">
          当前显示搜索结果（{{ entries.length }} 项），点击「刷新」返回目录浏览。
        </n-alert>

        <n-data-table
          v-model:checked-row-keys="checked"
          :columns="columns"
          :data="visible"
          :loading="loading"
          :row-key="(r: FileEntry) => r.path"
          :row-props="rowProps"
          size="small"
          style="margin-top: 10px; min-height: 280px"
        />
      </n-card>
    </div>

    <!-- 右键上下文菜单 -->
    <n-dropdown
      placement="bottom-start"
      trigger="manual"
      :x="ctx.x"
      :y="ctx.y"
      :options="ctxOptions"
      :show="ctx.show"
      :on-clickoutside="() => (ctx.show = false)"
      @select="onCtxSelect"
    />

    <!-- 编辑器 -->
    <n-modal
      v-model:show="editor.show"
      preset="card"
      :style="editor.fullscreen ? { width: '100vw', height: '100vh', margin: 0, borderRadius: 0 } : { width: 'min(1040px, 96vw)' }"
    >
      <template #header>
        <div class="editor-head">
          <span class="ws-mono editor-path">{{ editor.path }}</span>
          <n-tag v-if="editorDirty" size="tiny" type="warning" :bordered="false">未保存</n-tag>
          <n-tag size="tiny" :bordered="false">{{ editor.language }}</n-tag>
          <div class="editor-head-tools">
            <n-button size="tiny" quaternary :title="editor.fullscreen ? '退出全屏' : '全屏编辑'" @click="editor.fullscreen = !editor.fullscreen">
              <template #icon><n-icon :component="editor.fullscreen ? Minimize2 : Maximize2" :size="14" /></template>
            </n-button>
          </div>
        </div>
      </template>
      <CodeEditor
        v-model="editor.content"
        :language="editor.language"
        :dark="theme.isDark"
        :height="editor.fullscreen ? 'calc(100vh - 150px)' : '560px'"
        @save="saveFile(false)"
      />
      <template #footer>
        <n-space justify="space-between" align="center" style="width: 100%">
          <span class="ws-muted" style="font-size: 12px">
            <n-icon :component="WrapText" :size="13" style="vertical-align: middle" /> 权限 {{ editor.perm }} · Ctrl+S 保存（保持打开）
          </span>
          <n-space :size="8">
            <n-button quaternary @click="editor.show = false">关闭</n-button>
            <n-button secondary :loading="editor.saving" @click="saveFile(true)">保存并关闭</n-button>
            <n-button type="primary" :loading="editor.saving" @click="saveFile(false)">保存</n-button>
          </n-space>
        </n-space>
      </template>
    </n-modal>

    <!-- 新建 -->
    <n-modal v-model:show="creator.show" preset="card" :title="creator.type === 'dir' ? '新建目录' : '新建文件'" style="width: min(420px, 94vw)">
      <n-form label-placement="top">
        <n-form-item :label="`名称（将创建在 ${path}）`">
          <n-input v-model:value="creator.name" placeholder="例如 index.html" @keyup.enter="submitCreate" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="creator.show = false">取消</n-button>
          <n-button type="primary" @click="submitCreate">创建</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 重命名 -->
    <n-modal v-model:show="renamer.show" preset="card" title="重命名" style="width: min(420px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="新名称">
          <n-input v-model:value="renamer.name" @keyup.enter="submitRename" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="renamer.show = false">取消</n-button>
          <n-button type="primary" @click="submitRename">保存</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 宝塔经典 3×3 可视化权限弹窗 -->
    <n-modal v-model:show="perms.show" preset="card" title="修改权限" style="width: min(460px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="八进制权限（如 644、755）">
          <div style="display: flex; gap: 8px; width: 100%; align-items: center">
            <n-input v-model:value="perms.mode" maxlength="4" class="ws-mono" style="width: 120px" @keyup.enter="submitChmod" />
            <n-space :size="4">
              <n-button v-for="p in PERM_PRESETS" :key="p" size="tiny" :type="perms.mode === p ? 'primary' : 'default'" secondary @click="perms.mode = p">
                {{ p }}
              </n-button>
            </n-space>
          </div>
        </n-form-item>
      </n-form>
      <div class="perm-matrix">
        <div v-for="g in PERM_GROUPS" :key="g.key" class="perm-col">
          <div class="perm-col-title">{{ g.label }}</div>
          <n-checkbox
            v-for="b in PERM_BITS"
            :key="g.key + b.bit"
            :checked="hasPermBit(g.shift, b.bit)"
            @update:checked="(v: boolean) => setPermBit(g.shift, b.bit, v)"
          >
            {{ b.label }}
          </n-checkbox>
        </div>
      </div>
      <div class="ws-muted perm-path ws-mono">{{ perms.path }}</div>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="perms.show = false">取消</n-button>
          <n-button type="primary" @click="submitChmod">保存</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 压缩 -->
    <n-modal v-model:show="archiver.show" preset="card" title="压缩选中项" style="width: min(380px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="格式">
          <n-select
            v-model:value="archiver.format"
            :options="[
              { label: 'ZIP', value: 'zip' },
              { label: 'TAR.GZ', value: 'tar.gz' },
            ]"
          />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="archiver.show = false">取消</n-button>
          <n-button type="primary" :loading="archiver.busy" @click="compress">开始压缩</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 回收站 -->
    <n-drawer v-model:show="trash.show" placement="right" :width="520">
      <n-drawer-content title="回收站" :native-scrollbar="false">
        <n-space style="margin-bottom: 10px">
          <n-button size="small" secondary @click="openTrash">刷新</n-button>
          <n-popconfirm @positive-click="emptyTrash">
            <template #trigger><n-button size="small" type="error" quaternary>清空回收站</n-button></template>
            清空后文件无法恢复，确认继续？
          </n-popconfirm>
        </n-space>
        <n-alert v-if="!trash.rows.length && !trash.loading" type="info" :show-icon="true">回收站为空</n-alert>
        <div v-for="t in trash.rows" :key="t.id" class="trash-item">
          <div>
            <div class="trash-name">{{ t.name }}</div>
            <div class="ws-muted trash-sub">{{ t.orig }} · {{ formatTime(t.deleted) }}</div>
          </div>
          <n-space :size="4">
            <n-button size="tiny" secondary @click="restore(t.id)">
              <template #icon><Undo2 :size="13" /></template>
              恢复
            </n-button>
            <n-button size="tiny" quaternary type="error" @click="deleteTrashItem(t.id)">彻底删除</n-button>
          </n-space>
        </div>
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 12.5px;
  margin-top: 3px;
}
.usage-inline {
  margin-left: 8px;
  white-space: nowrap;
}
.drop-host {
  position: relative;
}
.drop-overlay {
  position: absolute;
  inset: 0;
  z-index: 20;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 10px;
  border: 2px dashed var(--ws-primary);
  border-radius: 10px;
  background: var(--ws-primary-soft);
  backdrop-filter: blur(2px);
  color: var(--ws-primary);
  font-weight: 600;
  pointer-events: none;
}
.drop-title {
  font-size: 15px;
}
.bookmark-bar {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  padding-bottom: 10px;
  border-bottom: 1px dashed var(--ws-border);
  margin-bottom: 10px;
}
.bm-label {
  font-size: 12px;
}
.bm-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 23px;
  padding: 0 9px;
  border-radius: 999px;
  border: 1px solid var(--ws-border);
  background: var(--ws-bg-soft);
  color: var(--ws-text-2);
  font-size: 12px;
  cursor: pointer;
  transition: all 0.12s;
}
.bm-chip:hover {
  border-color: var(--ws-primary);
  color: var(--ws-text);
}
.bm-chip.active {
  border-color: var(--ws-primary);
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  font-weight: 600;
}
.bm-del {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 14px;
  height: 14px;
  border: none;
  background: transparent;
  color: inherit;
  cursor: pointer;
  padding: 0;
  opacity: 0.65;
}
.bm-del:hover {
  opacity: 1;
}
.bm-sep {
  width: 1px;
  height: 14px;
  background: var(--ws-border);
  margin: 0 2px;
}
.bm-star {
  margin-left: auto;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 23px;
  padding: 0 9px;
  border-radius: 999px;
  border: 1px solid var(--ws-border);
  background: transparent;
  color: var(--ws-text-2);
  font-size: 12px;
  cursor: pointer;
}
.bm-star:hover,
.bm-star.starred {
  border-color: #f59e0b;
  color: #f59e0b;
  background: rgba(245, 158, 11, 0.08);
}
.path-bar {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--ws-border);
}
.crumb-wrap {
  flex: 1;
  min-width: 120px;
}
.toolbar {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-top: 10px;
}
.upload-bar {
  margin-top: 10px;
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 8px 12px;
  border-radius: 6px;
  background: var(--ws-primary-soft);
  font-size: 12px;
}
.upload-text {
  white-space: nowrap;
  color: var(--ws-primary);
  font-weight: 500;
}
.state-bar {
  margin-top: 10px;
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.clip-hint {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.file-name {
  display: flex;
  align-items: center;
  gap: 7px;
  cursor: pointer;
}
.file-name:hover {
  color: var(--ws-primary);
}
.icon-dir {
  color: #f59e0b;
  flex: none;
}
.icon-link {
  color: #06b6d4;
  flex: none;
}
.icon-code {
  color: #3b82f6;
  flex: none;
}
.icon-conf {
  color: #f97316;
  flex: none;
}
.icon-archive {
  color: #8b5cf6;
  flex: none;
}
.icon-image {
  color: #16a34a;
  flex: none;
}
.icon-file {
  color: var(--ws-text-2);
  flex: none;
}
.name-dir {
  font-weight: 600;
}
.perm-btn {
  border: none;
  background: transparent;
  color: var(--ws-text);
  font-size: 12.5px;
  padding: 2px 5px;
  border-radius: 4px;
  cursor: pointer;
}
.perm-btn:hover {
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
}
.perm-matrix {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 10px;
  margin-top: 6px;
}
.perm-col {
  background: var(--ws-bg-soft);
  border: 1px solid var(--ws-border);
  border-radius: 7px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.perm-col-title {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--ws-text);
  border-bottom: 1px solid var(--ws-border);
  padding-bottom: 4px;
}
.perm-path {
  font-size: 11.5px;
  margin-top: 10px;
  word-break: break-all;
}
.editor-head {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.editor-path {
  font-size: 13.5px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.editor-head-tools {
  margin-left: auto;
}
.trash-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 0;
  border-bottom: 1px solid var(--ws-border);
}
.trash-name {
  font-weight: 500;
}
.trash-sub {
  font-size: 12px;
  word-break: break-all;
}
</style>

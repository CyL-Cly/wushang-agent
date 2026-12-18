<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from 'vue'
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
  NForm,
  NFormItem,
  NInput,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import {
  RefreshCw,
  FolderPlus,
  FilePlus,
  Upload,
  Download,
  Trash2,
  Folder,
  File as FileIcon,
  Link2,
  Search,
  Pencil,
  Archive,
  Copy,
  Scissors,
  ClipboardPaste,
  KeyRound,
  Undo2,
} from 'lucide-vue-next'
import { fileApi, type FileEntry } from '../../api/modules'
import { errorMessage, formatBytes, formatTime } from '../../api/client'
import { useThemeStore } from '../../stores/theme'
import CodeEditor from '../../components/CodeEditor.vue'

const message = useMessage()
const theme = useThemeStore()

const path = ref('/www/wwwroot')
const entries = ref<FileEntry[]>([])
const parent = ref('/')
const usage = ref<Record<string, any>>({})
const loading = ref(false)
const showHidden = ref(false)
const checked = ref<string[]>([])
const searchMode = ref(false)
const keyword = ref('')
const fileInput = ref<HTMLInputElement | null>(null)

const clipboard = reactive({ mode: '' as '' | 'copy' | 'cut', paths: [] as string[] })

const visible = computed(() =>
  entries.value.filter((e) => showHidden.value || !e.name.startsWith('.')),
)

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

async function load(target = path.value) {
  loading.value = true
  searchMode.value = false
  try {
    const r = await fileApi.list(target)
    path.value = r.path
    parent.value = r.parent
    entries.value = r.entries
    usage.value = r.usage || {}
    checked.value = []
  } catch (e) {
    message.error('读取目录失败：' + errorMessage(e))
  } finally {
    loading.value = false
  }
}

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

// ------------------------- 编辑 -------------------------

const editor = reactive({
  show: false,
  path: '',
  content: '',
  perm: '',
  saving: false,
  language: 'plaintext',
})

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
    editor.perm = r.perm
    editor.language = languageOf(row.name)
    editor.show = true
  } catch (e) {
    message.error('打开失败：' + errorMessage(e))
  }
}

async function saveFile() {
  editor.saving = true
  try {
    await fileApi.write(editor.path, editor.content)
    message.success('已保存')
    editor.show = false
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

// ------------------------- 上传 / 下载 / 压缩 -------------------------

async function onUpload(e: Event) {
  const input = e.target as HTMLInputElement
  const files = Array.from(input.files || [])
  input.value = ''
  if (!files.length) return
  let ok = 0
  for (const f of files) {
    try {
      await fileApi.upload(path.value, f, true)
      ok++
    } catch (err) {
      message.error(`${f.name} 上传失败：${errorMessage(err)}`)
    }
  }
  if (ok) message.success(`已上传 ${ok} 个文件`)
  await load()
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

async function paste() {
  if (!clipboard.paths.length) return
  try {
    if (clipboard.mode === 'cut') await fileApi.move(path.value, clipboard.paths)
    else await fileApi.copy(path.value, clipboard.paths)
    message.success('粘贴完成')
    clipboard.mode = ''
    clipboard.paths = []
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

const columns = computed<DataTableColumns<FileEntry>>(() => [
  { type: 'selection' },
  {
    title: '名称',
    key: 'name',
    minWidth: 260,
    render: (row) =>
      h(
        'div',
        { class: 'file-name', onClick: () => open(row) },
        [
          h(row.is_dir ? Folder : row.is_link ? Link2 : FileIcon, { size: 15, class: row.is_dir ? 'icon-dir' : 'icon-file' }),
          h('span', { class: row.is_dir ? 'name-dir' : '' }, row.name),
        ],
      ),
  },
  { title: '大小', key: 'size', width: 110, render: (row) => (row.is_dir ? '-' : formatBytes(row.size)) },
  { title: '权限', key: 'perm', width: 110, render: (row) => h('span', { class: 'ws-mono' }, row.perm) },
  { title: '所有者', key: 'owner', width: 130, render: (row) => `${row.owner}:${row.group}` },
  { title: '修改时间', key: 'mtime', width: 170, render: (row) => formatTime(row.mtime) },
  {
    title: '操作',
    key: 'actions',
    width: 300,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          row.is_dir
            ? null
            : h(NButton, { size: 'tiny', quaternary: true, onClick: () => edit(row) }, { icon: () => h(Pencil, { size: 13 }), default: () => '编辑' }),
          row.is_dir
            ? null
            : h(NButton, { size: 'tiny', quaternary: true, onClick: () => download(row) }, { icon: () => h(Download, { size: 13 }), default: () => '下载' }),
          h(NButton, {
            size: 'tiny',
            quaternary: true,
            onClick: () => {
              renamer.path = row.path
              renamer.name = row.name
              renamer.show = true
            },
          }, { default: () => '重命名' }),
          h(NButton, {
            size: 'tiny',
            quaternary: true,
            onClick: () => {
              perms.path = row.path
              perms.mode = row.mode.toString(8).padStart(3, '0')
              perms.show = true
            },
          }, { icon: () => h(KeyRound, { size: 13 }), default: () => '权限' }),
          /\.(zip|tar\.gz|tgz|tar|gz)$/i.test(row.name)
            ? h(NButton, { size: 'tiny', quaternary: true, onClick: () => decompress(row) }, { icon: () => h(Archive, { size: 13 }), default: () => '解压' })
            : null,
        ],
      }),
  },
])

onMounted(() => load())
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">文件管理</h1>
        <div class="ws-muted head-sub">
          删除默认移入回收站，可随时恢复；编辑与保存均保留原文件权限。
          <template v-if="usage.total">
            当前分区：可用 {{ formatBytes(usage.avail) }} / 共 {{ formatBytes(usage.total) }}
          </template>
        </div>
      </div>
      <n-space>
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

    <n-card :bordered="true" content-style="padding: 12px">
      <div class="path-bar">
        <n-breadcrumb>
          <n-breadcrumb-item v-for="c in crumbs" :key="c.path" @click="load(c.path)">{{ c.label }}</n-breadcrumb-item>
        </n-breadcrumb>
        <n-input
          v-model:value="path"
          size="small"
          style="width: 280px"
          placeholder="输入路径后回车"
          @keyup.enter="load(path)"
        />
        <n-input
          v-model:value="keyword"
          size="small"
          style="width: 220px"
          placeholder="在当前目录搜索文件名"
          clearable
          @keyup.enter="search(keyword)"
        />
        <n-checkbox v-model:checked="showHidden">显示隐藏文件</n-checkbox>
      </div>

      <div class="toolbar">
        <n-space>
          <n-button size="small" secondary @click="load(parent)">上级目录</n-button>
          <n-button size="small" @click="((creator.type = 'file'), (creator.show = true))">
            <template #icon><FilePlus :size="14" /></template>
            新建文件
          </n-button>
          <n-button size="small" @click="((creator.type = 'dir'), (creator.show = true))">
            <template #icon><FolderPlus :size="14" /></template>
            新建目录
          </n-button>
          <n-button size="small" @click="fileInput?.click()">
            <template #icon><Upload :size="14" /></template>
            上传
          </n-button>
          <input ref="fileInput" type="file" multiple style="display: none" @change="onUpload" />
        </n-space>
        <n-space>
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
              <n-button size="small" quaternary :disabled="!checked.length">
                <template #icon><Trash2 :size="14" /></template>
                删除
              </n-button>
            </template>
            将选中的 {{ checked.length }} 项移入回收站？
          </n-popconfirm>
        </n-space>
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
        size="small"
        style="margin-top: 12px; min-height: 280px"
      />
    </n-card>

    <!-- 编辑器 -->
    <n-modal v-model:show="editor.show" preset="card" :title="editor.path" style="width: min(1000px, 96vw)">
      <CodeEditor v-model="editor.content" :language="editor.language" :dark="theme.isDark" height="560px" @save="saveFile" />
      <template #footer>
        <n-space justify="space-between">
          <span class="ws-muted">权限 {{ editor.perm }} · Ctrl+S 保存</span>
          <n-space>
            <n-button quaternary @click="editor.show = false">关闭</n-button>
            <n-button type="primary" :loading="editor.saving" @click="saveFile">保存</n-button>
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

    <!-- 权限 -->
    <n-modal v-model:show="perms.show" preset="card" title="修改权限" style="width: min(380px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="八进制权限（如 644、755）">
          <n-input v-model:value="perms.mode" maxlength="4" @keyup.enter="submitChmod" />
        </n-form-item>
      </n-form>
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
  font-size: 13px;
  margin-top: 4px;
}
.path-bar {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--ws-border);
}
.toolbar {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-top: 10px;
}
.file-name {
  display: flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
}
.file-name:hover {
  color: var(--n-primary-color, #2563eb);
}
.icon-dir {
  color: #f59e0b;
}
.icon-file {
  color: var(--ws-text-2);
}
.name-dir {
  font-weight: 500;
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

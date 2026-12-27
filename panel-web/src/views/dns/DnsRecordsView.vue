<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Plus, Upload, Download, Replace, Search, History, Trash2, Pencil, Copy } from 'lucide-vue-next'
import { dnsApi, type DnsRecord, type DnsZone } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'

const message = useMessage()
const route = useRoute()

const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA']
const typeOptions = RECORD_TYPES.map((t) => ({ label: t, value: t }))

const zones = ref<DnsZone[]>([])
const zoneId = ref<number | null>(null)
const filterType = ref<string | null>(null)
const keyword = ref('')
const checkedKeys = ref<string[]>([])
const zoneInfo = ref<Record<string, any> | null>(null)
const syncing = ref(false)

const records = useAsync(async () => {
  if (!zoneId.value) return { zone: {}, records: [] as DnsRecord[] }
  const r = await dnsApi.records(zoneId.value, {
    type: filterType.value || undefined,
    q: keyword.value.trim() || undefined,
  })
  zoneInfo.value = r.zone
  return r
})

const zoneOptions = computed(() =>
  zones.value
    .filter((z) => !z.lost)
    .map((z) => ({ label: `${z.domain}（${z.account_name || z.provider}）`, value: z.id })),
)

const unsupported = computed<string[]>(() => (zoneInfo.value?.unsupported_fields as string[]) || [])
const isCloudflare = computed(() => String(zoneInfo.value?.provider || '') === 'cloudflare')
const supportsRecords = computed(() => zoneInfo.value?.supports_records !== false)

const UNSUPPORTED_LABELS: Record<string, string> = {
  line: '线路 (line)',
  weight: '权重 (weight)',
  priority: '优先级 (priority)',
  proxied: '代理 (proxied)',
}
const unsupportedLabels = computed(() => unsupported.value.map((f) => UNSUPPORTED_LABELS[f] || f))
const isFieldUnsupported = (f: string) => unsupported.value.includes(f)
const isProxiableType = (t: string) => ['A', 'AAAA', 'CNAME'].includes(t)
const isEditableType = (t: string) => RECORD_TYPES.includes(t)

const rowKey = (r: DnsRecord) => `${r.record_id}|${r.value}`

// Expand multi-value record sets (e.g. HuaweiCloud, GoDaddy) so each value
// can be edited or deleted individually using its own old_value / value.
const data = computed<DnsRecord[]>(() => {
  const rows = records.data.value?.records || []
  const out: DnsRecord[] = []
  for (const r of rows) {
    if (Array.isArray(r.values) && r.values.length > 1) {
      for (const v of r.values) {
        out.push({ ...r, value: v })
      }
    } else {
      out.push(r)
    }
  }
  return out
})

const isMultiValueEditing = computed(() => Boolean(editor.editing && (editor.editing.values?.length || 0) > 1))

// ------------------------- 新增 / 编辑 -------------------------

const editor = reactive({
  show: false,
  saving: false,
  previewing: false,
  editing: null as DnsRecord | null,
  conflicts: [] as Array<{ kind: string; detail: string }>,
  form: {
    type: 'A',
    name: '',
    value: '',
    ttl: 600,
    priority: 0,
    line: '',
    weight: 0,
    proxied: false,
  },
})

function openAdd() {
  editor.editing = null
  editor.conflicts = []
  editor.form = {
    type: 'A',
    name: '',
    value: '',
    ttl: isCloudflare.value ? 1 : 600,
    priority: 0,
    line: '',
    weight: 0,
    proxied: false,
  }
  editor.show = true
}

function openEdit(row: DnsRecord) {
  editor.editing = row
  editor.conflicts = []
  editor.form = {
    type: row.type,
    name: row.name,
    value: row.value,
    ttl: row.ttl ?? (isCloudflare.value ? 1 : 600),
    priority: row.priority || 0,
    line: row.line || '',
    weight: row.weight || 0,
    proxied: row.proxied === 1,
  }
  editor.show = true
}

function duplicate(row: DnsRecord) {
  editor.editing = null
  editor.conflicts = []
  editor.form = {
    type: row.type,
    name: row.name,
    value: row.value,
    ttl: row.ttl ?? (isCloudflare.value ? 1 : 600),
    priority: row.priority || 0,
    line: row.line || '',
    weight: row.weight || 0,
    proxied: row.proxied === 1,
  }
  editor.show = true
}

watch(
  () => editor.form.proxied,
  (on) => {
    if (on && isCloudflare.value) editor.form.ttl = 1
  },
)

watch(
  () => editor.form.type,
  (t) => {
    if (!isProxiableType(t)) editor.form.proxied = false
  },
)

function buildPayload(dryRun: boolean) {
  const f = editor.form
  const body: Record<string, any> = {
    zone_id: zoneId.value,
    type: f.type,
    name: f.name,
    value: f.value,
    ttl: f.ttl ?? 0,
    dry_run: dryRun,
  }
  if (!isFieldUnsupported('priority') && ['MX', 'SRV'].includes(f.type)) {
    body.priority = f.priority ?? 0
  }
  if (!isFieldUnsupported('line')) {
    body.line = f.line
  }
  if (!isFieldUnsupported('weight')) {
    body.weight = f.weight ?? 0
  }
  if (isCloudflare.value && isProxiableType(f.type)) {
    body.proxied = f.proxied
  }
  if (editor.editing) {
    body.record_id = editor.editing.record_id
    body.old_value = editor.editing.value
  }
  return body
}

async function preview() {
  editor.previewing = true
  try {
    const r = editor.editing
      ? await dnsApi.updateRecord(editor.editing.record_id, buildPayload(true))
      : await dnsApi.addRecord(buildPayload(true))
    editor.conflicts = r.conflicts || []
    if (!editor.conflicts.length) message.success('预检通过，没有发现冲突')
  } catch (e) {
    message.error('预检失败：' + errorMessage(e))
  } finally {
    editor.previewing = false
  }
}

async function save() {
  editor.saving = true
  try {
    const r = editor.editing
      ? await dnsApi.updateRecord(editor.editing.record_id, buildPayload(false))
      : await dnsApi.addRecord(buildPayload(false))
    editor.conflicts = r.conflicts || []
    message.success(editor.editing ? '记录已修改' : '记录已添加')
    editor.show = false
    await records.run()
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    editor.saving = false
  }
}

async function remove(row: DnsRecord) {
  try {
    await dnsApi.deleteRecord(zoneId.value!, row.record_id, row.value)
    message.success('记录已删除')
    await records.run()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

async function batchDelete() {
  const items = data.value
    .filter((r) => checkedKeys.value.includes(rowKey(r)))
    .map((r) => ({ record_id: r.record_id, value: r.value }))
  if (!items.length) return
  try {
    const r = await dnsApi.batchRecords({ zone_id: zoneId.value, op: 'delete', ids: items, dry_run: false })
    message.success(`批量删除：成功 ${r.ok} 条，失败 ${r.failed} 条`)
    checkedKeys.value = []
    await records.run()
  } catch (e) {
    message.error('批量删除失败：' + errorMessage(e))
  }
}

async function syncRecords() {
  if (!zoneId.value || !supportsRecords.value) return
  syncing.value = true
  try {
    const r = await dnsApi.syncRecords(zoneId.value)
    message.success(`已从服务商同步 ${r.count} 条记录`)
    await records.run()
  } catch (e) {
    message.error('同步失败：' + errorMessage(e))
  } finally {
    syncing.value = false
  }
}

// ------------------------- 导入 / 导出 -------------------------

const importer = reactive({ show: false, text: '', dryRun: true, busy: false, result: '' })
const exporter = reactive({ show: false, busy: false })

async function runImport() {
  let parsed: any
  try {
    parsed = JSON.parse(importer.text)
  } catch {
    message.error('JSON 格式无效')
    return
  }
  const list = Array.isArray(parsed) ? parsed : parsed.records
  if (!Array.isArray(list)) {
    message.error('需要记录数组，或包含 records 字段的导出文件')
    return
  }
  importer.busy = true
  try {
    const r = await dnsApi.importRecords({ zone_id: zoneId.value, records: list, dry_run: importer.dryRun })
    importer.result = `${importer.dryRun ? '预检' : '导入'}完成：成功 ${r.ok} 条，失败 ${r.failed} 条`
    if (r.failed) {
      const first = r.results.find((x: any) => !x.ok)
      importer.result += `；首个错误：${first?.error || ''}`
    }
    if (!importer.dryRun) await records.run()
  } catch (e) {
    message.error('导入失败：' + errorMessage(e))
  } finally {
    importer.busy = false
  }
}

async function exportRecords() {
  if (!zoneId.value) return
  exporter.busy = true
  try {
    const r = await dnsApi.exportRecords(zoneId.value, true)
    const blob = new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${r.domain}-dns-records.json`
    a.click()
    URL.revokeObjectURL(url)
    message.success(`已导出 ${r.records.length} 条记录`)
  } catch (e) {
    message.error('导出失败：' + errorMessage(e))
  } finally {
    exporter.busy = false
  }
}

// ------------------------- 替换 IP / 解析检测 / 历史 -------------------------

const replace = reactive({ show: false, oldIp: '', newIp: '', dryRun: true, busy: false, result: '' })
const resolver = reactive({ show: false, domain: '', type: 'A', busy: false, result: '' })
const history = reactive({ show: false, rows: [] as any[], loading: false })

async function runReplace() {
  replace.busy = true
  replace.result = ''
  try {
    const r = await dnsApi.replaceIp({
      zone_id: zoneId.value,
      old_ip: replace.oldIp,
      new_ip: replace.newIp,
      dry_run: replace.dryRun,
    })
    replace.result = `匹配 ${r.matched} 条，变更 ${r.changed} 条${r.errors.length ? '；错误：' + r.errors.slice(0, 3).join('；') : ''}`
    if (!replace.dryRun) await records.run()
  } catch (e) {
    message.error('替换失败：' + errorMessage(e))
  } finally {
    replace.busy = false
  }
}

async function runResolve() {
  resolver.busy = true
  resolver.result = ''
  try {
    const r = await dnsApi.checkResolve(resolver.domain, resolver.type)
    resolver.result = r.ok ? `解析结果：${r.values.join('、') || '(空)'}` : `解析失败：${r.error || '未知错误'}`
  } catch (e) {
    message.error('检测失败：' + errorMessage(e))
  } finally {
    resolver.busy = false
  }
}

async function openHistory() {
  if (!zoneId.value) return
  history.show = true
  history.loading = true
  try {
    history.rows = await dnsApi.recordHistory(zoneId.value, 200)
  } catch (e) {
    message.error('获取历史失败：' + errorMessage(e))
  } finally {
    history.loading = false
  }
}

const columns = computed<DataTableColumns<DnsRecord>>(() => [
  { type: 'selection' },
  { title: '类型', key: 'type', width: 90, render: (r) => h(NTag, { size: 'small', bordered: false }, { default: () => r.type }) },
  { title: '名称', key: 'name', minWidth: 180 },
  {
    title: '值',
    key: 'value',
    minWidth: 220,
    render: (r) => h('span', { class: 'ws-mono' }, r.value),
  },
  {
    title: 'TTL',
    key: 'ttl',
    width: 80,
    render: (r) => {
      if (isCloudflare.value && r.ttl === 1) return '自动'
      if (!r.ttl) return '默认'
      return String(r.ttl)
    },
  },
  {
    title: '附加',
    key: 'extra',
    width: 170,
    render: (r) => {
      const parts: string[] = []
      if (r.priority) parts.push(`优先级 ${r.priority}`)
      if (r.line) parts.push(`线路 ${r.line}`)
      if (r.weight) parts.push(`权重 ${r.weight}`)
      if (r.proxied === 1) parts.push('已代理')
      return parts.join(' · ') || '-'
    },
  },
  {
    title: '操作',
    key: 'actions',
    width: 190,
    render: (row) => {
      const canEdit = supportsRecords.value && isEditableType(row.type)
      return h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NButton, { size: 'tiny', quaternary: true, disabled: !canEdit, onClick: () => openEdit(row) }, { icon: () => h(Pencil, { size: 13 }), default: () => '编辑' }),
          h(NButton, { size: 'tiny', quaternary: true, disabled: !canEdit, onClick: () => duplicate(row) }, { icon: () => h(Copy, { size: 13 }), default: () => '复制' }),
          h(
            NPopconfirm,
            { disabled: !canEdit, onPositiveClick: () => remove(row) },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error', disabled: !canEdit }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
              default: () => `确认删除 ${row.type} ${row.name} → ${row.value}？`,
            },
          ),
        ],
      })
    },
  },
])

async function loadZones() {
  try {
    zones.value = await dnsApi.zones()
    const q = Number(route.query.zone || 0)
    if (q && zones.value.some((z) => z.id === q)) zoneId.value = q
    else if (!zoneId.value && zones.value.length) zoneId.value = zones.value.find((z) => !z.lost)?.id ?? null
  } catch (e) {
    message.error('获取域名失败：' + errorMessage(e))
  }
}

watch(zoneId, () => {
  checkedKeys.value = []
  zoneInfo.value = null
  if (zoneId.value) void records.run()
})

onMounted(loadZones)
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">DNS 解析</h1>
        <div class="ws-muted head-sub"><router-link class="ws-link" to="/domains/zones">托管域名</router-link>的记录直接写入 DNS 服务商。修改、批量操作或导入前可用「预检」查看冲突。</div>
      </div>
      <n-space>
        <n-select v-model:value="zoneId" :options="zoneOptions" placeholder="选择域名" style="width: 260px" />
        <n-button secondary :disabled="!zoneId || !supportsRecords" :loading="syncing" @click="syncRecords">
          <template #icon><RefreshCw :size="15" /></template>
          同步
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="!zoneId" type="info" :show-icon="true" style="margin-bottom: 12px">
      请选择域名。如果列表为空，请先<router-link class="ws-link" to="/domains/accounts">添加 DNS 账号</router-link>并等待同步。
    </n-alert>
    <n-alert v-if="zoneInfo && !supportsRecords" type="error" :show-icon="true" style="margin-bottom: 12px">
      当前 DNS 服务商仅用于证书签发，不支持在此管理解析记录。
    </n-alert>
    <n-alert v-if="unsupportedLabels.length" type="warning" :show-icon="true" style="margin-bottom: 12px">
      当前服务商不支持以下字段，已禁用：{{ unsupportedLabels.join('、') }}
    </n-alert>
    <n-alert v-if="records.error.value" type="error" :show-icon="true" style="margin-bottom: 12px">
      {{ records.error.value }}
    </n-alert>

    <n-card :bordered="true" content-style="padding: 12px">
      <div class="toolbar">
        <n-space>
          <n-button type="primary" :disabled="!zoneId || !supportsRecords" @click="openAdd">
            <template #icon><Plus :size="15" /></template>
            添加记录
          </n-button>
          <n-popconfirm :disabled="!checkedKeys.length || !supportsRecords" @positive-click="batchDelete">
            <template #trigger>
              <n-button secondary :disabled="!checkedKeys.length || !supportsRecords">批量删除（{{ checkedKeys.length }}）</n-button>
            </template>
            确认删除选中的 {{ checkedKeys.length }} 条记录？
          </n-popconfirm>
        </n-space>
        <n-space>
          <n-select v-model:value="filterType" :options="typeOptions" placeholder="类型" clearable style="width: 110px" @update:value="records.run()" />
          <n-input v-model:value="keyword" placeholder="搜索名称或值" clearable style="width: 200px" @keyup.enter="records.run()" />
          <n-button quaternary @click="records.run()">
            <template #icon><Search :size="15" /></template>
            查询
          </n-button>
          <n-button quaternary :disabled="!zoneId || !supportsRecords" @click="importer.show = true">
            <template #icon><Upload :size="15" /></template>
            导入
          </n-button>
          <n-button quaternary :disabled="!zoneId || !supportsRecords" :loading="exporter.busy" @click="exportRecords">
            <template #icon><Download :size="15" /></template>
            导出
          </n-button>
          <n-button quaternary :disabled="!zoneId || !supportsRecords" @click="replace.show = true">
            <template #icon><Replace :size="15" /></template>
            替换 IP
          </n-button>
          <n-button quaternary :disabled="!zoneId" @click="resolver.show = true">
            <template #icon><Search :size="15" /></template>
            解析检测
          </n-button>
          <n-button quaternary :disabled="!zoneId" @click="openHistory">
            <template #icon><History :size="15" /></template>
            变更历史
          </n-button>
        </n-space>
      </div>

      <n-data-table
        v-model:checked-row-keys="checkedKeys"
        :columns="columns"
        :data="data"
        :loading="records.loading.value"
        :row-key="rowKey"
        size="small"
        style="margin-top: 12px; min-height: 240px"
      />
    </n-card>

    <!-- 新增 / 编辑 -->
    <n-modal v-model:show="editor.show" preset="card" :title="editor.editing ? '修改解析记录' : '添加解析记录'" style="width: min(520px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="类型">
          <n-select v-model:value="editor.form.type" :options="typeOptions" :disabled="isMultiValueEditing" />
          <template v-if="isMultiValueEditing" #feedback>多值记录集仅支持修改当前值或 TTL</template>
        </n-form-item>
        <n-form-item label="名称">
          <n-input v-model:value="editor.form.name" :disabled="isMultiValueEditing" placeholder="例如 www 或 @（主域名）" />
          <template v-if="isMultiValueEditing" #feedback>多值记录集仅支持修改当前值或 TTL</template>
        </n-form-item>
        <n-form-item label="值">
          <n-input v-model:value="editor.form.value" placeholder="A/AAAA 填 IP，CNAME 填目标域名，TXT 填文本" />
        </n-form-item>
        <n-form-item label="TTL（秒）">
          <n-input-number
            v-model:value="editor.form.ttl"
            :min="0"
            :max="86400"
            :disabled="isCloudflare && isProxiableType(editor.form.type) && editor.form.proxied"
            style="width: 100%"
          />
          <template #feedback>
            {{ isCloudflare ? '1 为自动（代理开启时强制自动），自定义 60–86400 秒' : '0 为服务商默认，自定义 60–86400 秒' }}
          </template>
        </n-form-item>
        <n-form-item v-if="['MX', 'SRV'].includes(editor.form.type)" label="优先级">
          <n-input-number
            v-model:value="editor.form.priority"
            :min="0"
            :max="65535"
            :disabled="isFieldUnsupported('priority')"
            style="width: 100%"
          />
          <template v-if="isFieldUnsupported('priority')" #feedback>当前服务商需在记录值开头填写优先级，例如 10 mail.example.com</template>
        </n-form-item>
        <n-form-item label="线路">
          <n-input
            v-model:value="editor.form.line"
            :disabled="isFieldUnsupported('line')"
            :placeholder="isFieldUnsupported('line') ? '当前服务商不支持线路设置' : '留空使用默认线路'"
          />
          <template v-if="isFieldUnsupported('line')" #feedback>当前服务商不支持线路字段</template>
        </n-form-item>
        <n-form-item label="权重">
          <n-input-number
            v-model:value="editor.form.weight"
            :min="0"
            :max="65535"
            :disabled="isFieldUnsupported('weight')"
            style="width: 100%"
          />
          <template v-if="isFieldUnsupported('weight')" #feedback>当前服务商不支持权重字段</template>
        </n-form-item>
        <n-form-item v-if="isCloudflare && isProxiableType(editor.form.type)" label="Cloudflare 代理">
          <n-switch v-model:value="editor.form.proxied" />
        </n-form-item>
      </n-form>
      <n-alert v-if="editor.conflicts.length" type="warning" :show-icon="true">
        <div v-for="(c, i) in editor.conflicts" :key="i">{{ c.detail || c.kind }}</div>
      </n-alert>
      <template #footer>
        <n-space justify="space-between">
          <n-button secondary :loading="editor.previewing" @click="preview">预检冲突</n-button>
          <n-space>
            <n-button quaternary @click="editor.show = false">取消</n-button>
            <n-button type="primary" :loading="editor.saving" @click="save">保存</n-button>
          </n-space>
        </n-space>
      </template>
    </n-modal>

    <!-- 导入 -->
    <n-modal v-model:show="importer.show" preset="card" title="导入解析记录" style="width: min(620px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="JSON 内容（导出文件或记录数组）">
          <n-input v-model:value="importer.text" type="textarea" :rows="10" placeholder='[{"type":"A","name":"www","value":"1.2.3.4","ttl":600}]' />
        </n-form-item>
        <n-form-item label="仅预检（不写入服务商）">
          <n-switch v-model:value="importer.dryRun" />
        </n-form-item>
      </n-form>
      <n-alert v-if="importer.result" type="info" :show-icon="true">{{ importer.result }}</n-alert>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="importer.show = false">关闭</n-button>
          <n-button type="primary" :loading="importer.busy" @click="runImport">开始</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 替换 IP -->
    <n-modal v-model:show="replace.show" preset="card" title="批量替换服务器 IP" style="width: min(460px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="原 IP">
          <n-input v-model:value="replace.oldIp" placeholder="例如 1.2.3.4" />
        </n-form-item>
        <n-form-item label="新 IP">
          <n-input v-model:value="replace.newIp" placeholder="例如 5.6.7.8" />
        </n-form-item>
        <n-form-item label="仅预检">
          <n-switch v-model:value="replace.dryRun" />
        </n-form-item>
      </n-form>
      <n-alert v-if="replace.result" type="info" :show-icon="true">{{ replace.result }}</n-alert>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="replace.show = false">关闭</n-button>
          <n-button type="primary" :loading="replace.busy" @click="runReplace">执行</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 解析检测 -->
    <n-modal v-model:show="resolver.show" preset="card" title="解析结果检测" style="width: min(460px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="域名">
          <n-input v-model:value="resolver.domain" placeholder="例如 www.example.com" />
        </n-form-item>
        <n-form-item label="记录类型">
          <n-select v-model:value="resolver.type" :options="typeOptions" />
        </n-form-item>
      </n-form>
      <n-alert v-if="resolver.result" type="info" :show-icon="true">{{ resolver.result }}</n-alert>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="resolver.show = false">关闭</n-button>
          <n-button type="primary" :loading="resolver.busy" @click="runResolve">检测</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 变更历史 -->
    <n-drawer v-model:show="history.show" placement="right" :width="520">
      <n-drawer-content title="解析变更历史" :native-scrollbar="false">
        <n-alert v-if="!history.rows.length && !history.loading" type="info" :show-icon="true">暂无变更记录</n-alert>
        <div v-for="h in history.rows" :key="h.id" class="hist-item">
          <div class="hist-head">
            <n-tag size="small" :bordered="false" :type="h.action === 'delete' ? 'error' : h.action === 'create' ? 'success' : 'info'">
              {{ h.action }}
            </n-tag>
            <span class="ws-mono">{{ h.type }} {{ h.name }}</span>
            <span class="ws-muted">{{ formatTime(h.t) }} · {{ h.user || '-' }}</span>
          </div>
          <div v-if="h.before && Object.keys(h.before).length" class="ws-muted hist-diff">变更前：{{ JSON.stringify(h.before) }}</div>
          <div v-if="h.after && Object.keys(h.after).length" class="ws-muted hist-diff">变更后：{{ JSON.stringify(h.after) }}</div>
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
.toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.hist-item {
  padding: 10px 0;
  border-bottom: 1px solid var(--ws-border);
}
.hist-head {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.hist-diff {
  font-size: 12px;
  margin-top: 4px;
  word-break: break-all;
}
</style>

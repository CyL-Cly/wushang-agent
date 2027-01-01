<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from 'vue'
import { RouterLink } from 'vue-router'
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
import { RefreshCw, Plus, Play, History, Trash2, Pencil } from 'lucide-vue-next'
import { dnsApi, type DdnsRule, type DnsZone } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'
import { ddnsRemediation } from '../../utils/ddnsRemediation'

const message = useMessage()

const zones = ref<DnsZone[]>([])
const note = ref('')
const rules = useAsync(async () => {
  const r = await dnsApi.ddns()
  note.value = r.note
  return r.rules
})

const zoneOptions = computed(() =>
  zones.value.filter((z) => !z.lost).map((z) => ({ label: z.domain, value: z.id })),
)

const sourceOptions = [
  { label: '公网 IPv4（public4）', value: 'public4' },
  { label: '公网 IPv6（public6）', value: 'public6' },
  { label: '指定网卡（interface）', value: 'interface' },
]
const typeOptions = [
  { label: 'A', value: 'A' },
  { label: 'AAAA', value: 'AAAA' },
]

const editor = reactive({
  show: false,
  saving: false,
  editing: null as DdnsRule | null,
  form: { zone_id: null as number | null, name: '', type: 'A', source: 'public4', iface: '', interval: 300, enabled: true },
})

const history = reactive({ show: false, rows: [] as any[], loading: false, rule: null as DdnsRule | null })

function openAdd() {
  editor.editing = null
  editor.form = {
    zone_id: zones.value.find((z) => !z.lost)?.id ?? null,
    name: '',
    type: 'A',
    source: 'public4',
    iface: '',
    interval: 300,
    enabled: true,
  }
  editor.show = true
}

function openEdit(row: DdnsRule) {
  editor.editing = row
  editor.form = {
    zone_id: row.zone_id,
    name: row.name,
    type: row.type,
    source: row.source,
    iface: row.iface || '',
    interval: row.interval || 300,
    enabled: row.enabled,
  }
  editor.show = true
}

async function save() {
  if (!editor.form.zone_id) {
    message.warning('请选择域名')
    return
  }
  editor.saving = true
  try {
    if (editor.editing) {
      await dnsApi.updateDdns(editor.editing.id, {
        source: editor.form.source,
        iface: editor.form.iface,
        interval: editor.form.interval,
        enabled: editor.form.enabled,
      })
      message.success('规则已更新')
    } else {
      await dnsApi.createDdns({ ...editor.form })
      message.success('规则已创建')
    }
    editor.show = false
    await rules.run()
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    editor.saving = false
  }
}

async function runNow(row: DdnsRule) {
  try {
    const r = await dnsApi.runDdns(row.id)
    if (r.ok) {
      message.success(r.changed ? `已更新为 ${r.ip}${r.verified ? '（解析已验证）' : ''}` : r.message || '地址未变化，无需提交')
    } else {
      message.error('更新失败：' + r.message)
    }
    await rules.run()
  } catch (e) {
    message.error('执行失败：' + errorMessage(e))
  }
}

async function toggle(row: DdnsRule, value: boolean) {
  try {
    await dnsApi.updateDdns(row.id, { enabled: value })
    row.enabled = value
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
    await rules.run()
  }
}

async function remove(row: DdnsRule) {
  try {
    await dnsApi.deleteDdns(row.id)
    message.success('规则已删除')
    await rules.run()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

async function openHistory(row: DdnsRule) {
  history.show = true
  history.rule = row
  history.rows = []
  history.loading = true
  try {
    const r = await dnsApi.ddnsHistory(row.id, 100)
    if (history.rule?.id !== row.id) return
    history.rows = r.history.map((item) => ({ ...item, tip: ddnsRemediation(item.ok, item.message) }))
  } catch (e) {
    if (history.rule?.id === row.id) message.error('获取历史失败：' + errorMessage(e))
  } finally {
    if (history.rule?.id === row.id) history.loading = false
  }
}

const sourceLabel = (s: string) => sourceOptions.find((o) => o.value === s)?.label || s

const columns = computed<DataTableColumns<DdnsRule>>(() => [
  {
    title: '记录',
    key: 'name',
    minWidth: 180,
    render: (row) => h('div', null, [
      h('div', { class: 'rule-name' }, row.name),
      h(RouterLink, { class: 'ws-link rule-sub', to: { path: '/domains/records', query: { zone: row.zone_id } } }, () => row.domain),
    ]),
  },
  { title: '类型', key: 'type', width: 80, render: (row) => h(NTag, { size: 'small', bordered: false }, { default: () => row.type }) },
  {
    title: '地址来源',
    key: 'source',
    minWidth: 170,
    render: (row) => sourceLabel(row.source) + (row.iface ? ` · ${row.iface}` : ''),
  },
  { title: '周期', key: 'interval', width: 90, render: (row) => `${row.interval}s` },
  { title: '最近 IP', key: 'last_ip', minWidth: 140, render: (row) => h('span', { class: 'ws-mono' }, row.last_ip || '-') },
  {
    title: '最近执行',
    key: 'last_run',
    minWidth: 190,
    render: (row) => {
      const tip = ddnsRemediation(row.last_ok, row.last_result)
      return h('div', null, [
        h('div', null, row.last_run ? formatTime(row.last_run) : '未执行'),
        row.last_result ? h('div', { class: 'ws-muted rule-sub' }, row.last_result) : null,
        tip ? h('div', { class: 'ddns-tip' }, tip) : null,
      ])
    },
  },
  {
    title: '启用',
    key: 'enabled',
    width: 90,
    render: (row) => h(NSwitch, { value: row.enabled, size: 'small', 'onUpdate:value': (v: boolean) => toggle(row, v) }),
  },
  {
    title: '操作',
    key: 'actions',
    width: 260,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NButton, { size: 'tiny', secondary: true, onClick: () => runNow(row) }, { icon: () => h(Play, { size: 13 }), default: () => '立即更新' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => openHistory(row) }, { icon: () => h(History, { size: 13 }), default: () => '历史' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => openEdit(row) }, { icon: () => h(Pencil, { size: 13 }), default: () => '编辑' }),
          h(
            NPopconfirm,
            { onPositiveClick: () => remove(row) },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
              default: () => '删除后不再自动更新该记录，确认删除？',
            },
          ),
        ],
      }),
  },
])

onMounted(async () => {
  try {
    zones.value = await dnsApi.zones()
  } catch (e) {
    message.error('获取域名失败：' + errorMessage(e))
  }
  await rules.run()
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">DDNS 动态解析</h1>
        <div class="ws-muted head-sub">检测公网或网卡地址，IP 变化时自动更新 <router-link class="ws-link" to="/domains/records">A/AAAA 记录</router-link>并验证解析结果。</div>
      </div>
      <n-space>
        <n-button secondary @click="rules.run()">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button type="primary" :disabled="!zoneOptions.length" @click="openAdd">
          <template #icon><Plus :size="15" /></template>
          新建规则
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="!zoneOptions.length && rules.data.value" type="info" style="margin-bottom: 12px">
      暂无可用域名。请在 <router-link class="ws-link" to="/domains/accounts">DNS 账号</router-link>中添加账号或同步域名。
    </n-alert>
    <n-alert v-if="note" type="warning" :show-icon="true" style="margin-bottom: 12px">{{ note }}</n-alert>
    <n-alert v-if="rules.error.value" type="error" :show-icon="true" style="margin-bottom: 12px">{{ rules.error.value }}</n-alert>

    <n-card :bordered="true" content-style="padding: 0">
      <n-data-table
        :columns="columns"
        :data="rules.data.value || []"
        :loading="rules.loading.value"
        :row-key="(r: DdnsRule) => r.id"
        size="small"
        style="min-height: 200px"
      />
    </n-card>

    <n-modal v-model:show="editor.show" preset="card" :title="editor.editing ? '编辑 DDNS 规则' : '新建 DDNS 规则'" style="width: min(480px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="域名">
          <n-select v-model:value="editor.form.zone_id" :options="zoneOptions" :disabled="!!editor.editing" />
        </n-form-item>
        <n-form-item label="记录名称">
          <n-input v-model:value="editor.form.name" :disabled="!!editor.editing" placeholder="例如 home 或 @（主域名）" />
        </n-form-item>
        <n-form-item label="记录类型">
          <n-select v-model:value="editor.form.type" :options="typeOptions" :disabled="!!editor.editing" />
        </n-form-item>
        <n-form-item label="地址来源">
          <n-select v-model:value="editor.form.source" :options="sourceOptions" />
        </n-form-item>
        <n-form-item v-if="editor.form.source === 'interface'" label="网卡名称">
          <n-input v-model:value="editor.form.iface" placeholder="例如 eth0；留空使用默认路由网卡" />
        </n-form-item>
        <n-form-item label="检查周期（秒）">
          <n-input-number v-model:value="editor.form.interval" :min="30" :max="86400" style="width: 100%" />
        </n-form-item>
        <n-form-item label="启用">
          <n-switch v-model:value="editor.form.enabled" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="editor.show = false">取消</n-button>
          <n-button type="primary" :loading="editor.saving" @click="save">保存</n-button>
        </n-space>
      </template>
    </n-modal>

    <n-drawer v-model:show="history.show" placement="right" :width="520">
      <n-drawer-content :title="`执行历史 · ${history.rule?.name || ''}`" :native-scrollbar="false">
        <n-alert v-if="!history.rows.length && !history.loading" type="info" :show-icon="true">暂无历史记录</n-alert>
        <div v-for="(h, index) in history.rows" :key="h.id" class="hist-item">
          <div class="hist-head">
            <n-tag size="small" :bordered="false" :type="h.ok ? 'success' : 'error'">{{ h.ok ? '成功' : '失败' }}</n-tag>
            <span class="ws-mono">{{ h.ip || '-' }}</span>
            <span class="ws-muted">{{ formatTime(h.t) }}</span>
          </div>
          <div class="ws-muted hist-msg">{{ h.message || '' }}</div>
          <div v-if="h.tip && h.tip !== history.rows[index - 1]?.tip" class="ddns-tip">{{ h.tip }}</div>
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
.rule-name {
  font-weight: 500;
}
.rule-sub {
  font-size: 12px;
}
:deep(.ddns-tip) {
  margin-top: 3px;
  padding-left: 6px;
  border-left: 2px solid var(--ws-warn);
  font-size: 12px;
  overflow-wrap: anywhere;
}
.hist-item {
  padding: 10px 0;
  border-bottom: 1px solid var(--ws-border);
}
.hist-head {
  display: flex;
  align-items: center;
  gap: 8px;
}
.hist-msg {
  font-size: 12px;
  margin-top: 4px;
}
</style>

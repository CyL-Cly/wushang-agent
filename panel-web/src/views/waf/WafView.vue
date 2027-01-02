<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from 'vue'
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NPopconfirm,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Trash2 } from 'lucide-vue-next'
import { wafApi } from '../../api/modules'
import { errorMessage } from '../../api/client'
import { useUnsavedGuard } from '../../composables/useUnsavedGuard'

const message = useMessage()
type Row = Record<string, any>

const data = ref<Row | null>(null)
const saving = ref(false)
const rules = reactive<Record<string, boolean>>({})
const custom = ref('')
const disabledRules = ref('')
const ip = reactive({ ip: '', mode: 'block', remark: '' })
const logs = ref<Row[]>([])

// Only fields submitted by “保存并重载” belong to this draft.
const settings = computed(() => ({
  enabled: !!data.value?.enabled,
  cc_enabled: !!data.value?.cc_enabled,
  cc_rate: data.value?.cc_rate,
  rules: { ...rules },
  custom: custom.value,
  disabled_rules: disabledRules.value,
}))
const snapshot = computed(() => JSON.stringify(settings.value))
const baseline = ref<string | null>(null)
const dirty = computed(() => baseline.value !== null && snapshot.value !== baseline.value)
useUnsavedGuard({ dirty, onSave: save })

async function load() {
  try {
    const d = await wafApi.get()
    logs.value = (d.attacks || []).map((a: Row, i: number) => ({ ...a, _k: i }))
    // IP and log actions also refresh this page. Keep any edits made meanwhile.
    if (dirty.value && data.value) {
      data.value.ips = d.ips
      return
    }
    d.cc_rate = Number(d.cc_rate || 120)
    data.value = d
    for (const id of Object.keys(rules)) delete rules[id]
    for (const r of d.rules || []) rules[r.id] = !!r.enabled
    custom.value = (d.custom || []).join('\n')
    disabledRules.value = (d.disabled_rules || []).join('\n')
    baseline.value = snapshot.value
  } catch (e) {
    message.error('读取 WAF 配置失败：' + errorMessage(e))
  }
}

async function save(): Promise<boolean> {
  if (saving.value) return false
  if (!data.value?.openresty) {
    message.warning('请先安装或启用 OpenResty，再保存 WAF 配置')
    return false
  }
  const submitted = snapshot.value
  const draft = settings.value
  saving.value = true
  try {
    const result = await wafApi.save({
      ...draft,
      cc_rate: Number(draft.cc_rate || 120),
      custom: draft.custom
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean),
      disabled_rules: draft.disabled_rules
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean),
    })
    if (result.saved === false) throw new Error('WAF 配置未保存')
    baseline.value = submitted
    message.success('WAF 配置已保存并重载')
    await load()
    return !dirty.value
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
    return false
  } finally {
    saving.value = false
  }
}

async function addIp() {
  if (!ip.ip.trim()) return
  try {
    await wafApi.addIp(ip.ip.trim(), ip.mode as 'block' | 'allow', ip.remark)
    message.success('已添加')
    ip.ip = ''
    ip.remark = ''
    await load()
  } catch (e) {
    message.error('添加失败：' + errorMessage(e))
  }
}

async function removeIp(id: number) {
  try {
    await wafApi.removeIp(id)
    await load()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

async function clearLogs() {
  try {
    await wafApi.clearLogs()
    message.success('拦截日志已清空')
    await load()
  } catch (e) {
    message.error('清空失败：' + errorMessage(e))
  }
}

const ipColumns = computed<DataTableColumns<Row>>(() => [
  { title: 'IP / 网段', key: 'ip', minWidth: 160, render: (r) => h('span', { class: 'ws-mono' }, r.ip) },
  {
    title: '模式',
    key: 'mode',
    width: 100,
    render: (r) => h(NTag, { size: 'small', bordered: false, type: r.mode === 'allow' ? 'success' : 'error' }, { default: () => (r.mode === 'allow' ? '放行' : '拦截') }),
  },
  { title: '备注', key: 'remark', minWidth: 160, render: (r) => r.remark || '-' },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NPopconfirm,
        { onPositiveClick: () => removeIp(row.id) },
        {
          trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
          default: () => `删除 ${row.ip}？`,
        },
      ),
  },
])

const logColumns = computed<DataTableColumns<Row>>(() => [
  { title: '时间', key: 'time', width: 170 },
  { title: '来源 IP', key: 'ip', width: 140, render: (r) => h('span', { class: 'ws-mono' }, r.ip) },
  { title: '站点', key: 'host', minWidth: 150 },
  { title: 'URI', key: 'uri', minWidth: 220, render: (r) => h('span', { class: 'ws-mono uri' }, r.uri) },
  { title: '规则', key: 'rule', width: 140, render: (r) => h(NTag, { size: 'small', bordered: false, type: 'warning' }, { default: () => r.rule }) },
  { title: 'UA', key: 'ua', minWidth: 200, render: (r) => r.ua || '-' },
])

onMounted(load)
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">WAF</h1>
        <div class="ws-muted head-sub">基于 <router-link class="ws-link" to="/sites/webserver?server=openresty">OpenResty</router-link> Lua 的<router-link class="ws-link" to="/sites">站点</router-link>防护：规则开关（含 SafeLine 通用规则集与站点拦截链）、CC 限速、IP 黑白名单与拦截日志。</div>
      </div>
      <n-space>
        <n-button secondary @click="load">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button type="primary" :loading="saving" :disabled="!data?.openresty" @click="save">保存并重载</n-button>
      </n-space>
    </div>

    <n-alert v-if="data && !data.openresty" type="warning" :show-icon="true" style="margin-bottom: 12px">
      高级 WAF 需要 OpenResty。请先<router-link class="ws-link" to="/software?app=openresty">安装或启用 OpenResty</router-link>，再到<router-link class="ws-link" to="/sites">网站管理</router-link>开启站点防护。普通 Nginx 仅提供原生访问控制与限流。
    </n-alert>

    <n-card v-if="data" :bordered="true" title="全局设置" style="margin-bottom: 12px">
      <div class="row">
        <span>启用 WAF</span>
        <n-switch v-model:value="data.enabled" />
      </div>
      <div class="row">
        <span>启用 CC 频率限制</span>
        <n-switch v-model:value="data.cc_enabled" />
      </div>
      <div class="row">
        <span>CC 阈值（每分钟每 IP 请求数）</span>
        <n-input-number v-model:value="data.cc_rate" :min="1" :max="100000" style="width: 160px" />
      </div>
      <div class="rules">
        <div v-for="r in data.rules" :key="r.id" class="row">
          <span>{{ r.name }}</span>
          <n-switch v-model:value="rules[r.id]" />
        </div>
      </div>
      <n-form label-placement="top" style="margin-top: 10px">
        <n-form-item label="自定义拦截规则（每行一条 Lua 表达式，命中即拦截）">
          <n-input v-model:value="custom" type="textarea" :rows="4" class="ws-mono" placeholder="例如 ngx.var.uri:find('/admin') and ngx.var.remote_addr ~= '1.2.3.4'" />
        </n-form-item>
        <n-form-item label="禁用规则 ID（每行一个，命中后不再拦截该条规则，用于消除误报）">
          <n-input v-model:value="disabledRules" type="textarea" :rows="3" class="ws-mono" placeholder="例如 65718" />
        </n-form-item>
      </n-form>
    </n-card>

    <n-card v-if="data" :bordered="true" title="IP 黑白名单" style="margin-bottom: 12px">
      <div class="add-row">
        <n-input v-model:value="ip.ip" placeholder="IP 或 CIDR，如 1.2.3.4 或 10.0.0.0/8" style="width: 240px" />
        <n-select
          v-model:value="ip.mode"
          style="width: 120px"
          :options="[
            { label: '拦截', value: 'block' },
            { label: '放行', value: 'allow' },
          ]"
        />
        <n-input v-model:value="ip.remark" placeholder="备注" style="width: 180px" />
        <n-button type="primary" @click="addIp">添加</n-button>
      </div>
      <n-data-table :columns="ipColumns" :data="data.ips || []" :row-key="(r: Row) => r.id" size="small" style="margin-top: 12px" />
    </n-card>

    <n-card v-if="data" :bordered="true" title="拦截日志">
      <n-space style="margin-bottom: 10px">
        <n-button size="small" secondary @click="load">刷新</n-button>
        <n-popconfirm @positive-click="clearLogs">
          <template #trigger><n-button size="small" quaternary type="error">清空日志</n-button></template>
          清空全部 WAF 拦截日志？
        </n-popconfirm>
      </n-space>
      <n-data-table :columns="logColumns" :data="logs" :row-key="(r: Row) => r._k" size="small" />
    </n-card>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 6px 0;
  font-size: 13px;
}
.rules {
  margin-top: 8px;
  padding-top: 8px;
  border-top: 1px dashed var(--ws-border);
}
.add-row {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
}
.uri {
  word-break: break-all;
}
</style>

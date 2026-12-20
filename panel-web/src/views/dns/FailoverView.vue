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
import { RefreshCw, Plus, Activity, History, Trash2, Pencil, ArrowLeftRight } from 'lucide-vue-next'
import { dnsApi, type DnsZone, type FailoverRule } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'

const message = useMessage()

const zones = ref<DnsZone[]>([])
const note = ref('')
const rules = useAsync(async () => {
  const r = await dnsApi.failover()
  note.value = r.note
  return r.rules
})

const zoneOptions = computed(() => zones.value.filter((z) => !z.lost).map((z) => ({ label: z.domain, value: z.id })))

const defaultForm = () => ({
  zone_id: null as number | null,
  name: '',
  type: 'A',
  primary_ip: '',
  backups: '',
  proto: 'http',
  port: 80,
  path: '/',
  check_host: '',
  expect_status: '',
  expect_body: '',
  interval: 60,
  timeout: 5,
  fail_threshold: 3,
  recover_threshold: 5,
  cooldown: 600,
  auto_failback: true,
  mode: 'auto',
  enabled: true,
})

const editor = reactive({
  show: false,
  saving: false,
  editing: null as FailoverRule | null,
  form: defaultForm(),
})

const history = reactive({ show: false, rows: [] as any[], checks: [] as any[], loading: false, rule: null as FailoverRule | null })
const switcher = reactive({ show: false, rule: null as FailoverRule | null, ip: '', busy: false })

function openAdd() {
  editor.editing = null
  editor.form = defaultForm()
  editor.form.zone_id = zones.value.find((z) => !z.lost)?.id ?? null
  editor.show = true
}

function openEdit(row: FailoverRule) {
  editor.editing = row
  editor.form = {
    zone_id: row.zone_id,
    name: row.name,
    type: row.type,
    primary_ip: row.primary_ip,
    backups: (row.backups || []).join(', '),
    proto: row.proto,
    port: row.port,
    path: row.path,
    check_host: row.check_host || '',
    expect_status: row.expect_status || '',
    expect_body: row.expect_body || '',
    interval: row.interval,
    timeout: row.timeout,
    fail_threshold: row.fail_threshold,
    recover_threshold: row.recover_threshold,
    cooldown: row.cooldown,
    auto_failback: row.auto_failback,
    mode: row.mode,
    enabled: row.enabled,
  }
  editor.show = true
}

function payload() {
  const f = editor.form
  return {
    zone_id: f.zone_id,
    name: f.name,
    type: f.type,
    primary_ip: f.primary_ip,
    backups: f.backups,
    proto: f.proto,
    port: f.port,
    path: f.path,
    check_host: f.check_host,
    expect_status: f.expect_status,
    expect_body: f.expect_body,
    interval: f.interval,
    timeout: f.timeout,
    fail_threshold: f.fail_threshold,
    recover_threshold: f.recover_threshold,
    cooldown: f.cooldown,
    auto_failback: f.auto_failback,
    mode: f.mode,
    enabled: f.enabled,
  }
}

async function save() {
  if (!editor.form.zone_id) {
    message.warning('请选择域名')
    return
  }
  editor.saving = true
  try {
    if (editor.editing) {
      await dnsApi.updateFailover(editor.editing.id, payload())
      message.success('策略已更新')
    } else {
      await dnsApi.createFailover(payload())
      message.success('策略已创建')
    }
    editor.show = false
    await rules.run()
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    editor.saving = false
  }
}

async function checkNow(row: FailoverRule) {
  try {
    const r = await dnsApi.checkFailover(row.id)
    if (r.switched) message.warning(`已自动切换：${r.message}`)
    else if (r.ok) message.success(`主服务器正常（${r.latency_ms}ms，状态码 ${r.status_code || '-'}）`)
    else message.error(`检查失败：${r.message}`)
    await rules.run()
  } catch (e) {
    message.error('检查失败：' + errorMessage(e))
  }
}

function openSwitch(row: FailoverRule) {
  switcher.rule = row
  switcher.ip = row.active_ip === row.primary_ip ? row.backups[0] || row.primary_ip : row.primary_ip
  switcher.show = true
}

async function doSwitch() {
  if (!switcher.rule) return
  switcher.busy = true
  try {
    await dnsApi.switchFailover(switcher.rule.id, switcher.ip)
    message.success(`已切换到 ${switcher.ip}`)
    switcher.show = false
    await rules.run()
  } catch (e) {
    message.error('切换失败：' + errorMessage(e))
  } finally {
    switcher.busy = false
  }
}

async function toggle(row: FailoverRule, value: boolean) {
  try {
    await dnsApi.updateFailover(row.id, { ...row, backups: row.backups, enabled: value })
    row.enabled = value
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
    await rules.run()
  }
}

async function remove(row: FailoverRule) {
  try {
    await dnsApi.deleteFailover(row.id)
    message.success('策略已删除')
    await rules.run()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

async function openHistory(row: FailoverRule) {
  history.show = true
  history.rule = row
  history.loading = true
  try {
    const r = await dnsApi.failoverHistory(row.id, 100)
    history.rows = r.history
    history.checks = r.checks
  } catch (e) {
    message.error('获取历史失败：' + errorMessage(e))
  } finally {
    history.loading = false
  }
}

const stateTag = (row: FailoverRule) => {
  const map: Record<string, { type: 'success' | 'error' | 'warning' | 'default'; label: string }> = {
    healthy: { type: 'success', label: '主服务器正常' },
    failed_over: { type: 'error', label: '已切换到备用' },
    unknown: { type: 'default', label: '未知' },
    degraded: { type: 'warning', label: '异常' },
  }
  const s = map[row.state] || { type: 'default', label: row.state || '未知' }
  return h(NTag, { size: 'small', bordered: false, type: s.type }, { default: () => s.label })
}

const columns = computed<DataTableColumns<FailoverRule>>(() => [
  {
    title: '记录',
    key: 'name',
    minWidth: 170,
    render: (row) => h('div', null, [
      h('div', { class: 'rule-name' }, row.name),
      h(RouterLink, { class: 'ws-link rule-sub', to: { path: '/domains/records', query: { zone: row.zone_id } } }, () => row.domain),
    ]),
  },
  {
    title: '主 / 备用 IP',
    key: 'ips',
    minWidth: 220,
    render: (row) =>
      h('div', { class: 'ws-mono' }, [
        h('div', null, `主 ${row.primary_ip}`),
        h('div', { class: 'ws-muted rule-sub' }, `备 ${(row.backups || []).join('、')}`),
      ]),
  },
  {
    title: '检查方式',
    key: 'proto',
    minWidth: 180,
    render: (row) => `${row.proto.toUpperCase()} ${row.port}${row.proto === 'tcp' ? '' : row.path}${row.mode === 'manual' ? ' · 仅检测' : ''}`,
  },
  { title: '状态', key: 'state', minWidth: 150, render: (row) => stateTag(row) },
  {
    title: '当前解析',
    key: 'active_ip',
    minWidth: 150,
    render: (row) => h('span', { class: 'ws-mono' }, row.active_ip || '-'),
  },
  {
    title: '最近检查',
    key: 'last_check',
    minWidth: 190,
    render: (row) =>
      h('div', null, [
        h(RouterLink, {
          class: 'ws-link', title: '查看此策略的解析监控',
          to: { path: '/domains/health', query: { rule: row.id } },
        }, () => row.last_check ? formatTime(row.last_check) : '未检查'),
        row.last_error ? h('div', { class: 'ws-muted rule-sub' }, row.last_error) : null,
      ]),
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
    width: 300,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NButton, { size: 'tiny', secondary: true, onClick: () => checkNow(row) }, { icon: () => h(Activity, { size: 13 }), default: () => '立即检查' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => openSwitch(row) }, { icon: () => h(ArrowLeftRight, { size: 13 }), default: () => '手动切换' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => openHistory(row) }, { icon: () => h(History, { size: 13 }), default: () => '历史' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => openEdit(row) }, { icon: () => h(Pencil, { size: 13 }), default: () => '编辑' }),
          h(
            NPopconfirm,
            { onPositiveClick: () => remove(row) },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
              default: () => '删除后不再执行健康检查与切换，确认删除？',
            },
          ),
        ],
      }),
  },
])

const switchOptions = computed(() => {
  const r = switcher.rule
  if (!r) return []
  return [r.primary_ip, ...(r.backups || [])].map((ip) => ({ label: ip, value: ip }))
})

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
        <h1 class="ws-page-title">故障切换</h1>
        <div class="ws-muted head-sub">
          直接探测目标服务器（固定 Host 与 TLS SNI，不受当前 DNS 解析影响）；主服务器连续失败达阈值后自动切换到备用 IP，恢复后按配置回切。<router-link class="ws-link" to="/domains/health">查看解析监控</router-link>
        </div>
      </div>
      <n-space>
        <n-button secondary @click="rules.run()">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button type="primary" :disabled="!zoneOptions.length" @click="openAdd">
          <template #icon><Plus :size="15" /></template>
          新建策略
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
        :row-key="(r: FailoverRule) => r.id"
        size="small"
        style="min-height: 200px"
      />
    </n-card>

    <!-- 新建 / 编辑 -->
    <n-modal v-model:show="editor.show" preset="card" :title="editor.editing ? '编辑故障切换策略' : '新建故障切换策略'" style="width: min(640px, 94vw)">
      <n-form label-placement="top">
        <div class="form-grid">
          <n-form-item label="域名">
            <n-select v-model:value="editor.form.zone_id" :options="zoneOptions" :disabled="!!editor.editing" />
          </n-form-item>
          <n-form-item label="记录名称">
            <n-input v-model:value="editor.form.name" :disabled="!!editor.editing" placeholder="例如 www 或 @" />
          </n-form-item>
          <n-form-item label="记录类型">
            <n-select
              v-model:value="editor.form.type"
              :disabled="!!editor.editing"
              :options="[
                { label: 'A', value: 'A' },
                { label: 'AAAA', value: 'AAAA' },
              ]"
            />
          </n-form-item>
          <n-form-item label="模式">
            <n-select
              v-model:value="editor.form.mode"
              :options="[
                { label: '自动切换', value: 'auto' },
                { label: '仅检测（手动切换）', value: 'manual' },
              ]"
            />
          </n-form-item>
          <n-form-item label="主服务器 IP">
            <n-input v-model:value="editor.form.primary_ip" placeholder="例如 1.2.3.4" />
          </n-form-item>
          <n-form-item label="备用 IP（逗号分隔）">
            <n-input v-model:value="editor.form.backups" placeholder="例如 5.6.7.8, 9.10.11.12" />
          </n-form-item>
          <n-form-item label="检查协议">
            <n-select
              v-model:value="editor.form.proto"
              :options="[
                { label: 'HTTP', value: 'http' },
                { label: 'HTTPS', value: 'https' },
                { label: 'TCP', value: 'tcp' },
              ]"
            />
          </n-form-item>
          <n-form-item label="端口">
            <n-input-number v-model:value="editor.form.port" :min="1" :max="65535" style="width: 100%" />
          </n-form-item>
          <n-form-item v-if="editor.form.proto !== 'tcp'" label="检查路径">
            <n-input v-model:value="editor.form.path" placeholder="/" />
          </n-form-item>
          <n-form-item v-if="editor.form.proto !== 'tcp'" label="Host / SNI（可选）">
            <n-input v-model:value="editor.form.check_host" placeholder="默认使用记录名称" />
          </n-form-item>
          <n-form-item v-if="editor.form.proto !== 'tcp'" label="期望状态码（可选）">
            <n-input v-model:value="editor.form.expect_status" placeholder="例如 200、200-299 或 200,204" />
          </n-form-item>
          <n-form-item v-if="editor.form.proto !== 'tcp'" label="响应内容匹配（可选）">
            <n-input v-model:value="editor.form.expect_body" placeholder="响应体需包含的文本" />
          </n-form-item>
          <n-form-item label="检查周期（秒）">
            <n-input-number v-model:value="editor.form.interval" :min="10" :max="86400" style="width: 100%" />
          </n-form-item>
          <n-form-item label="请求超时（秒）">
            <n-input-number v-model:value="editor.form.timeout" :min="1" :max="60" style="width: 100%" />
          </n-form-item>
          <n-form-item label="连续失败次数">
            <n-input-number v-model:value="editor.form.fail_threshold" :min="1" :max="100" style="width: 100%" />
          </n-form-item>
          <n-form-item label="连续恢复次数">
            <n-input-number v-model:value="editor.form.recover_threshold" :min="1" :max="100" style="width: 100%" />
          </n-form-item>
          <n-form-item label="切换冷却时间（秒）">
            <n-input-number v-model:value="editor.form.cooldown" :min="0" :max="86400" style="width: 100%" />
          </n-form-item>
          <n-form-item label="主服务器恢复后自动回切">
            <n-switch v-model:value="editor.form.auto_failback" />
          </n-form-item>
          <n-form-item label="启用">
            <n-switch v-model:value="editor.form.enabled" />
          </n-form-item>
        </div>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="editor.show = false">取消</n-button>
          <n-button type="primary" :loading="editor.saving" @click="save">保存</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 手动切换 -->
    <n-modal v-model:show="switcher.show" preset="card" title="手动切换解析目标" style="width: min(420px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="目标 IP">
          <n-select v-model:value="switcher.ip" :options="switchOptions" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="switcher.show = false">取消</n-button>
          <n-button type="primary" :loading="switcher.busy" @click="doSwitch">切换</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 历史 -->
    <n-drawer v-model:show="history.show" placement="right" :width="560">
      <n-drawer-content :title="`切换与探测历史 · ${history.rule?.name || ''}`" :native-scrollbar="false">
        <h4 class="drawer-sub">切换事件</h4>
        <n-alert v-if="!history.rows.length && !history.loading" type="info" :show-icon="true">暂无切换记录</n-alert>
        <div v-for="h in history.rows" :key="h.id" class="hist-item">
          <div class="hist-head">
            <n-tag size="small" :bordered="false" :type="h.ok ? 'success' : 'error'">{{ h.event || (h.ok ? '成功' : '失败') }}</n-tag>
            <span class="ws-mono">{{ h.from_ip || '-' }} → {{ h.to_ip || '-' }}</span>
            <span class="ws-muted">{{ formatTime(h.t) }}</span>
          </div>
          <div class="ws-muted hist-msg">{{ h.message || '' }}</div>
        </div>

        <h4 class="drawer-sub">最近健康检查</h4>
        <div v-for="c in history.checks" :key="c.id" class="hist-item">
          <div class="hist-head">
            <n-tag size="small" :bordered="false" :type="c.ok ? 'success' : 'error'">{{ c.ok ? '正常' : '失败' }}</n-tag>
            <span class="ws-mono">{{ c.target_ip }}</span>
            <span class="ws-muted">{{ formatTime(c.t) }} · {{ c.latency_ms }}ms · {{ c.status_code || '-' }}</span>
          </div>
          <div v-if="c.error" class="ws-muted hist-msg">{{ c.error }}</div>
        </div>
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
  max-width: 900px;
}
.rule-name {
  font-weight: 500;
}
.rule-sub {
  font-size: 12px;
}
.form-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 0 16px;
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
.hist-msg {
  font-size: 12px;
  margin-top: 4px;
}
.drawer-sub {
  margin: 16px 0 8px;
  font-size: 13px;
  color: var(--ws-text-2);
}
</style>

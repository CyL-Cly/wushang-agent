<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NDataTable,
  NEmpty,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NSpin,
  NSwitch,
  NTag,
  NTooltip,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Plus, PlugZap, Pencil, Trash2, ShieldCheck } from 'lucide-vue-next'
import { api, type TaskItem } from '../../api'
import { certApi, dnsApi, type DnsAccount, type DnsProvider, type DnsZone, type Row } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'
import { isTaskActive, isTaskSuccess, taskStateLabel, useTaskStore } from '../../stores/tasks'

const message = useMessage()
const tasks = useTaskStore()

const accounts = useAsync(() => dnsApi.accounts())
watch(() => tasks.newSuccesses, (completed) => {
  if (completed.some((t) => t.kind === 'dns-sync')) void accounts.poll()
})
const providers = ref<DnsProvider[]>([])

const modal = reactive({
  show: false,
  editing: null as DnsAccount | null,
  saving: false,
  testing: false,
  testResult: '' as string,
  testOk: false,
})

const form = reactive({
  type: '',
  name: '',
  remark: '',
  credentials: {} as Record<string, string>,
})

const currentProvider = computed(() => providers.value.find((p) => p.type === form.type) || null)
const providerOptions = computed(() => providers.value.map((p) => ({ label: p.name, value: p.type })))

async function loadProviders() {
  try {
    providers.value = await dnsApi.providers()
  } catch (e) {
    message.error('获取服务商列表失败：' + errorMessage(e))
  }
}

function resetForm() {
  form.name = ''
  form.remark = ''
  form.credentials = {}
  modal.testResult = ''
  modal.testOk = false
}

function openAdd() {
  modal.editing = null
  resetForm()
  form.type = providers.value[0]?.type || ''
  modal.show = true
}

function openEdit(row: DnsAccount) {
  modal.editing = row
  form.type = row.type
  form.name = row.name
  form.remark = row.remark || ''
  form.credentials = { ...(row.credentials || {}) }
  modal.testResult = ''
  modal.testOk = false
  modal.show = true
}

function onTypeChange() {
  if (!modal.editing) form.credentials = {}
  modal.testResult = ''
}

async function testCredentials() {
  if (!form.type) return
  modal.testing = true
  modal.testResult = ''
  try {
    const r = await dnsApi.testAccount(
      modal.editing
        ? { id: modal.editing.id }
        : { type: form.type, credentials: { ...form.credentials } },
    )
    modal.testOk = true
    if (!r.can_list) {
      modal.testResult = r.message || '该服务商不支持自动查询域名'
    } else {
      const preview = (r.domains || []).slice(0, 8).join('、')
      modal.testResult = `连接成功，共 ${r.count} 个托管域名${preview ? '：' + preview : ''}${
        (r.domains || []).length > 8 ? ' …' : ''
      }`
    }
  } catch (e) {
    modal.testOk = false
    modal.testResult = '连接失败：' + errorMessage(e)
  } finally {
    modal.testing = false
  }
}

// ------------------------- 选择域名申请证书 -------------------------

const picker = reactive({
  show: false,
  accountId: 0,
  accountName: '',
  loading: false,
  error: '',
  zones: [] as DnsZone[],
  selected: [] as string[],
  keyword: '',
  manual: '',
  ca: 'letsencrypt',
  googleReady: false,
  email: '',
  keyType: 'ec-384',
  staging: false,
  applySites: true,
  submitting: false,
  result: '',
})

const pickerFiltered = computed(() => {
  const kw = picker.keyword.trim().toLowerCase()
  if (!kw) return picker.zones
  return picker.zones.filter((z) => z.domain.toLowerCase().includes(kw))
})

const pickerAllSelected = computed(
  () => pickerFiltered.value.length > 0 && pickerFiltered.value.every((z) => picker.selected.includes(z.domain)),
)

// 勾选的域名 + 手动补充的域名，去重后一起提交。
const pickerDomains = computed(() => {
  const out: string[] = []
  const seen = new Set<string>()
  const push = (raw: string) => {
    const v = raw.trim().toLowerCase().replace(/\.$/, '')
    if (!v || seen.has(v)) return
    seen.add(v)
    out.push(v)
  }
  for (const d of picker.selected) push(d)
  for (const part of picker.manual.split(/[\s,;，；]+/)) push(part)
  return out
})

function togglePickerDomain(domain: string, checked: boolean) {
  const set = new Set(picker.selected)
  if (checked) set.add(domain)
  else set.delete(domain)
  picker.selected = [...set]
}

function togglePickerAll(checked: boolean) {
  const set = new Set(picker.selected)
  for (const z of pickerFiltered.value) {
    if (checked) set.add(z.domain)
    else set.delete(z.domain)
  }
  picker.selected = [...set]
}

function pickerCertType(row: DnsZone): 'default' | 'success' | 'error' | 'warning' {
  if (row.cert_status === 'issued') return 'success'
  if (row.cert_status === 'failed') return 'error'
  if (!row.cert_status) return 'default'
  return 'warning'
}

function pickerCertLabel(row: DnsZone) {
  if (!row.cert_status) return '无证书'
  if (row.cert_status === 'issued') return '已签发'
  if (row.cert_status === 'failed') return '签发失败'
  return row.cert_status
}

// 首次同步由后端在保存账号时启动；等它结束后再读取域名列表。
async function waitForSyncTask(taskId: string, timeoutMs = 120000): Promise<TaskItem | null> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    let t: TaskItem | null = null
    try {
      t = await api.task(taskId)
    } catch {
      return null // 查询失败不阻塞流程，直接读取已同步到的域名
    }
    if (!isTaskActive(t)) return t
    await new Promise((r) => window.setTimeout(r, 1500))
  }
  return null
}

async function loadPickerZones() {
  const list = await dnsApi.zones(picker.accountId)
  // 只有托管中且权威的域名可以申请证书；失联或归属冲突的域名不提供勾选。
  picker.zones = list.filter((z) => !z.lost && z.authoritative)
}

async function openDomainPicker(account: DnsAccount, syncTask?: Row) {
  picker.show = true
  picker.accountId = account.id
  picker.accountName = account.name
  picker.zones = []
  picker.selected = []
  picker.keyword = ''
  picker.manual = ''
  picker.result = ''
  picker.error = ''
  picker.staging = false
  picker.applySites = true
  picker.keyType = 'ec-384'
  picker.loading = true
  try {
    try {
      const renewal = await certApi.renewal()
      picker.ca = renewal.default_ca || 'letsencrypt'
      picker.email = renewal.email || ''
      picker.googleReady = Boolean(renewal.google_registered || renewal.google_eab_configured)
    } catch {
      picker.ca = 'letsencrypt'
      picker.email = ''
      picker.googleReady = false
    }
    if (syncTask && syncTask.id != null) {
      const t = await waitForSyncTask(String(syncTask.id))
      if (t && !isTaskSuccess(t)) {
        picker.error = '域名同步失败：' + (String(t.result || '').trim() || taskStateLabel(t))
      }
    }
    await loadPickerZones()
  } catch (e) {
    picker.error = '读取域名失败：' + errorMessage(e)
  } finally {
    picker.loading = false
  }
}

async function submitPicker() {
  const domains = pickerDomains.value
  if (!domains.length) {
    message.warning('请先勾选需要申请证书的域名')
    return
  }
  if (picker.ca === 'google' && !picker.googleReady) {
    message.warning('尚未配置 Google Trust Services，请先在证书列表的 CA 设置中完成配置')
    return
  }
  picker.submitting = true
  picker.result = ''
  try {
    const r = await certApi.issue({
      account_id: picker.accountId,
      domains,
      ca: picker.ca,
      email: picker.email.trim(),
      key_type: picker.keyType,
      staging: picker.staging,
      force: false,
      apply_sites: picker.applySites,
    })
    const created = r.tasks.filter((t: any) => !t.skipped)
    const skipped = r.tasks.filter((t: any) => t.skipped)
    const text =
      `已创建 ${created.length} 个签发任务` +
      (skipped.length ? `，${skipped.length} 个域名跳过：${skipped.map((s: any) => s.domain).join('、')}` : '')
    if (created.length) {
      message.success(text)
      picker.show = false
      tasks.openTaskCenter(created[0])
    } else {
      picker.result = text
    }
  } catch (e) {
    message.error('申请失败：' + errorMessage(e))
  } finally {
    picker.submitting = false
  }
}

async function save() {
  if (!form.type) {
    message.warning('请选择 DNS 服务商')
    return
  }
  modal.saving = true
  const editing = !!modal.editing
  try {
    const r = editing
      ? await dnsApi.updateAccount(modal.editing!.id, {
          name: form.name,
          remark: form.remark,
          credentials: { ...form.credentials },
        })
      : await dnsApi.addAccount({
          type: form.type,
          name: form.name,
          remark: form.remark,
          credentials: { ...form.credentials },
        })
    modal.show = false
    await accounts.run()
    if (editing) {
      message.success('账号已更新，后台正在重新同步域名')
      // 后端在保存账号时已启动同步，直接展示该任务的实时日志。
      if (r.sync_task) tasks.openTaskCenter(r.sync_task)
    } else {
      // 新账号不会自动为全部域名申请证书，由用户在弹窗中勾选。
      message.success('账号已保存：正在同步域名，请在弹窗中选择需要申请证书的域名')
      await openDomainPicker(r, r.sync_task)
    }
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    modal.saving = false
  }
}

async function syncNow(row: DnsAccount) {
  try {
    const r = await dnsApi.syncAccount(row.id)
    message.success('同步任务已创建')
    tasks.openTaskCenter(r)
  } catch (e) {
    message.error('同步失败：' + errorMessage(e))
  }
}

async function remove(row: DnsAccount, force = false) {
  try {
    await dnsApi.deleteAccount(row.id, force)
    message.success('账号已删除')
    await accounts.run()
  } catch (e) {
    const msg = errorMessage(e)
    if (!force && msg.includes('证书')) {
      message.warning(msg + '（如确认删除，可再次点击并选择强制删除）')
      forceDeleteId.value = row.id
      return
    }
    message.error('删除失败：' + msg)
  }
}

const forceDeleteId = ref<number | null>(null)

const columns = computed<DataTableColumns<DnsAccount>>(() => [
  {
    title: '名称',
    key: 'name',
    minWidth: 160,
    render: (row) =>
      h('div', { class: 'acc-name' }, [
        h(RouterLink, {
          class: 'acc-title ws-link', title: '查看该账号的托管域名',
          to: { path: '/domains/zones', query: { account: row.id } },
        }, () => row.name),
        row.remark ? h('div', { class: 'ws-muted acc-remark' }, row.remark) : null,
      ]),
  },
  {
    title: '服务商',
    key: 'provider_name',
    minWidth: 140,
    render: (row) => h(NTag, { size: 'small', bordered: false, type: 'info' }, { default: () => row.provider_name || row.type }),
  },
  {
    title: '状态',
    key: 'status',
    minWidth: 220,
    render: (row) =>
      row.last_error
        ? h(NTooltip, { trigger: 'hover' }, {
            trigger: () => h(NTag, { size: 'small', type: 'error', bordered: false }, { default: () => '异常' }),
            default: () => row.last_error,
          })
        : h(NTag, { size: 'small', type: 'success', bordered: false }, { default: () => '正常' }),
  },
  {
    title: '最近同步',
    key: 'last_sync',
    minWidth: 170,
    render: (row) => (row.last_sync ? formatTime(row.last_sync) : '尚未同步'),
  },
  {
    title: '操作',
    key: 'actions',
    width: 220,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NButton, { size: 'tiny', secondary: true, onClick: () => syncNow(row) }, { icon: () => h(RefreshCw, { size: 13 }), default: () => '同步' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => openEdit(row) }, { icon: () => h(Pencil, { size: 13 }), default: () => '编辑' }),
          h(
            NPopconfirm,
            { onPositiveClick: () => remove(row, forceDeleteId.value === row.id) },
            {
              trigger: () =>
                h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
              default: () =>
                forceDeleteId.value === row.id
                  ? '该账号下仍有证书，强制删除会同时移除域名同步记录。确认继续？'
                  : '删除账号会同时清理已同步的域名记录，确认删除？',
            },
          ),
        ],
      }),
  },
])

onMounted(async () => {
  await loadProviders()
  await accounts.run()
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">DNS 账号</h1>
        <div class="ws-muted head-sub">
          保存账号后会自动同步全部<router-link class="ws-link" to="/domains/zones">托管域名</router-link>，并弹出域名选择框，由你决定为哪些域名申请<router-link class="ws-link" to="/ssl/certificates">证书</router-link>；未勾选的域名不会创建<router-link class="ws-link" to="/tasks">签发任务</router-link>。每 6 小时自动同步一次。
        </div>
      </div>
      <n-space>
        <n-button secondary @click="accounts.run()">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button type="primary" @click="openAdd">
          <template #icon><Plus :size="15" /></template>
          添加账号
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="accounts.error.value" type="error" :show-icon="true" style="margin-bottom: 12px">
      {{ accounts.error.value }}
    </n-alert>

    <n-card :bordered="true" content-style="padding: 0">
      <n-data-table
        :columns="columns"
        :data="accounts.data.value || []"
        :loading="accounts.loading.value"
        :row-key="(r: DnsAccount) => r.id"
        size="small"
        style="min-height: 200px"
      />
    </n-card>

    <n-modal
      v-model:show="modal.show"
      preset="card"
      :title="modal.editing ? '编辑 DNS 账号' : '添加 DNS 账号'"
      style="width: min(560px, 94vw)"
    >
      <n-form label-placement="top">
        <n-form-item label="服务商">
          <n-select
            v-model:value="form.type"
            :options="providerOptions"
            :disabled="!!modal.editing"
            placeholder="请选择 DNS 服务商"
            @update:value="onTypeChange"
          />
        </n-form-item>
        <n-form-item label="账号名称（可选）">
          <n-input v-model:value="form.name" placeholder="留空则使用服务商名称" />
        </n-form-item>
        <n-form-item label="备注（可选）">
          <n-input v-model:value="form.remark" placeholder="例如：生产域名账号" />
        </n-form-item>
        <template v-if="currentProvider">
          <n-form-item v-for="f in currentProvider.fields" :key="f.key" :label="f.label + (f.required ? ' *' : '')">
            <n-input
              v-model:value="form.credentials[f.key]"
              :type="f.secret ? 'password' : 'text'"
              :show-password-on="f.secret ? 'click' : undefined"
              :placeholder="f.hint || (modal.editing && f.secret ? '留空保持原值' : '')"
              autocomplete="off"
            />
            <template v-if="f.hint" #feedback>{{ f.hint }}</template>
          </n-form-item>
        </template>
      </n-form>

      <n-alert v-if="modal.testResult" :type="modal.testOk ? 'success' : 'error'" :show-icon="true" style="margin-top: 4px">
        {{ modal.testResult }}
      </n-alert>

      <template #footer>
        <n-space justify="space-between">
          <n-button secondary :loading="modal.testing" @click="testCredentials">
            <template #icon><PlugZap :size="15" /></template>
            测试连接
          </n-button>
          <n-space>
            <n-button quaternary @click="modal.show = false">取消</n-button>
            <n-button type="primary" :loading="modal.saving" @click="save">保存</n-button>
          </n-space>
        </n-space>
      </template>
    </n-modal>

    <!-- 保存账号后选择要为哪些域名申请证书 -->
    <n-modal
      v-model:show="picker.show"
      preset="card"
      title="选择要申请证书的域名"
      style="width: min(620px, 94vw)"
      :mask-closable="!picker.submitting"
    >
      <n-alert type="info" :show-icon="true" style="margin-bottom: 12px">
        账号「{{ picker.accountName }}」的域名已同步。只有勾选的域名会申请证书（每个域名签发 主域名 + 泛域名），未勾选的域名不会创建签发任务。
      </n-alert>

      <div v-if="picker.loading" class="picker-loading">
        <n-spin size="small" />
        <span class="ws-muted">正在同步域名，请稍候…</span>
      </div>

      <n-alert v-if="picker.error" type="error" :show-icon="true" style="margin-bottom: 12px">{{ picker.error }}</n-alert>

      <template v-if="!picker.loading">
        <div v-if="picker.zones.length" class="picker-toolbar">
          <n-input v-model:value="picker.keyword" placeholder="搜索域名" clearable size="small" style="width: 200px" />
          <n-checkbox
            :checked="pickerAllSelected"
            @update:checked="(v: boolean) => togglePickerAll(v)"
          >
            全选当前列表
          </n-checkbox>
          <span class="ws-muted">已选 {{ pickerDomains.length }} 个</span>
        </div>

        <div v-if="picker.zones.length" class="picker-list">
          <div v-for="z in pickerFiltered" :key="z.id" class="picker-row">
            <n-checkbox
              :checked="picker.selected.includes(z.domain)"
              @update:checked="(v: boolean) => togglePickerDomain(z.domain, v)"
            />
            <span class="picker-domain">{{ z.domain }}</span>
            <n-tag size="small" :bordered="false" :type="pickerCertType(z)">{{ pickerCertLabel(z) }}</n-tag>
          </div>
          <div v-if="!pickerFiltered.length" class="ws-muted picker-empty">没有匹配的域名</div>
        </div>

        <n-empty v-else description="该账号没有可申请证书的托管域名（服务商不支持自动查询域名时，可在下方手动填写）" style="margin: 12px 0" />

        <n-form label-placement="top" style="margin-top: 12px">
          <n-form-item label="手动补充域名（可选，多个域名用空格或逗号分隔）">
            <n-input v-model:value="picker.manual" placeholder="例如：example.com、sub.example.com" />
          </n-form-item>
          <n-form-item label="证书颁发机构">
            <n-select
              v-model:value="picker.ca"
              :options="[
                { label: 'Let\'s Encrypt', value: 'letsencrypt' },
                { label: 'ZeroSSL', value: 'zerossl' },
                { label: 'Google Trust Services', value: 'google' },
              ]"
              @update:value="picker.staging = false"
            />
          </n-form-item>
          <n-alert v-if="picker.ca === 'google' && !picker.googleReady" type="warning" :show-icon="true" style="margin-bottom: 12px">
            尚未配置 Google Trust Services EAB 凭据，请先在证书列表的 CA 设置中完成配置。
          </n-alert>
          <n-form-item label="ACME 联系邮箱（可选）">
            <n-input v-model:value="picker.email" placeholder="留空则按每个域名使用 admin@域名" />
          </n-form-item>
          <n-form-item label="密钥类型">
            <n-select
              v-model:value="picker.keyType"
              :options="[
                { label: 'ECC P-384（推荐）', value: 'ec-384' },
                { label: 'ECC P-256', value: 'ec-256' },
                { label: 'RSA 3072', value: 'rsa3072' },
                { label: 'RSA 2048', value: 'rsa2048' },
                { label: 'RSA 4096', value: 'rsa4096' },
              ]"
            />
          </n-form-item>
          <n-form-item v-if="picker.ca === 'letsencrypt'" label="使用 Let's Encrypt 测试环境">
            <n-switch v-model:value="picker.staging" />
          </n-form-item>
          <n-form-item label="签发后自动部署到匹配站点">
            <n-switch v-model:value="picker.applySites" />
          </n-form-item>
        </n-form>

        <n-alert v-if="picker.result" type="info" :show-icon="true">{{ picker.result }}</n-alert>
      </template>

      <template #footer>
        <n-space justify="end">
          <n-button quaternary :disabled="picker.submitting" @click="picker.show = false">暂不申请</n-button>
          <n-button
            type="primary"
            :loading="picker.submitting"
            :disabled="picker.loading || !pickerDomains.length"
            @click="submitPicker"
          >
            <template #icon><ShieldCheck :size="15" /></template>
            为所选域名申请证书（{{ pickerDomains.length }}）
          </n-button>
        </n-space>
      </template>
    </n-modal>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.acc-title {
  font-weight: 500;
}
.acc-remark {
  font-size: 12px;
}
.picker-loading {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 16px 0;
}
.picker-toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 8px;
}
.picker-list {
  max-height: 260px;
  overflow-y: auto;
  border: 1px solid var(--n-border-color, rgba(128, 128, 128, 0.25));
  border-radius: 6px;
  padding: 4px 8px;
}
.picker-row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 0;
}
.picker-domain {
  flex: 1;
  font-size: 13px;
  word-break: break-all;
}
.picker-empty {
  padding: 12px 0;
  text-align: center;
  font-size: 13px;
}
</style>

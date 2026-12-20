<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NTag,
  NTooltip,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Plus, PlugZap, Pencil, Trash2 } from 'lucide-vue-next'
import { dnsApi, type DnsAccount, type DnsProvider } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'
import { useTaskStore } from '../../stores/tasks'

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

async function save() {
  if (!form.type) {
    message.warning('请选择 DNS 服务商')
    return
  }
  modal.saving = true
  try {
    const r = modal.editing
      ? await dnsApi.updateAccount(modal.editing.id, {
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
    message.success(
      modal.editing
        ? '账号已更新，后台正在重新同步域名'
        : '账号已保存：后台正在同步域名，并为缺失证书的域名自动创建签发任务',
    )
    modal.show = false
    await accounts.run()
    // 后端在保存账号时已启动首次同步，直接展示该任务的实时日志。
    if (r.sync_task) tasks.openTaskCenter(r.sync_task)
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
          保存账号后会自动同步全部<router-link class="ws-link" to="/domains/zones">托管域名</router-link>，并为缺少<router-link class="ws-link" to="/ssl/certificates">证书</router-link>的域名创建<router-link class="ws-link" to="/tasks">签发任务</router-link>。每 6 小时自动同步一次。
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
</style>

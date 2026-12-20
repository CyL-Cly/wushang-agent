<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from 'vue'
import {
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
  NTabPane,
  NTabs,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, KeyRound, Trash2, Plus } from 'lucide-vue-next'
import { accountApi } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'

const message = useMessage()
type Row = Record<string, any>

const users = ref<Row[]>([])
const sessions = ref<Row[]>([])
const events = ref<Row[]>([])
const addUser = reactive({ show: false, username: '', password: '', role: 'readonly', busy: false })
const pwd = reactive({ show: false, id: 0, name: '', value: '', busy: false })
const selfPwd = reactive({ old: '', next: '', busy: false })
const banIp = ref('')

async function load() {
  try {
    const [u, s, e] = await Promise.all([
      accountApi.users(),
      accountApi.sessions(),
      accountApi.loginEvents(100),
    ])
    users.value = u
    sessions.value = s
    events.value = (e || []).map((item: Row, i: number) => ({ ...item, _k: i }))
  } catch (err) {
    message.error('读取账号信息失败：' + errorMessage(err))
  }
}

async function createUser() {
  if (!addUser.username.trim() || addUser.password.length < 8) {
    message.warning('用户名不能为空，密码至少 8 位')
    return
  }
  addUser.busy = true
  try {
    await accountApi.createUser(addUser.username.trim(), addUser.password, addUser.role)
    message.success('账号已创建')
    addUser.show = false
    addUser.username = ''
    addUser.password = ''
    await load()
  } catch (e) {
    message.error('创建失败：' + errorMessage(e))
  } finally {
    addUser.busy = false
  }
}

async function toggleUser(row: Row) {
  try {
    await accountApi.updateUser(row.id, { disabled: !row.disabled })
    message.success('已更新')
    await load()
  } catch (e) {
    message.error('更新失败：' + errorMessage(e))
  }
}

async function changeRole(row: Row, role: string) {
  try {
    await accountApi.updateUser(row.id, { role })
    message.success('角色已更新')
    await load()
  } catch (e) {
    message.error('更新失败：' + errorMessage(e))
  }
}

async function removeUser(row: Row) {
  try {
    await accountApi.deleteUser(row.id)
    message.success('账号已删除')
    await load()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

function openPwd(row: Row) {
  pwd.id = row.id
  pwd.name = row.name
  pwd.value = ''
  pwd.show = true
}

async function savePwd() {
  if (pwd.value.length < 8) {
    message.warning('密码至少 8 位')
    return
  }
  pwd.busy = true
  try {
    await accountApi.resetPassword(pwd.id, pwd.value)
    message.success('密码已更新')
    pwd.show = false
    await load()
  } catch (e) {
    message.error('更新失败：' + errorMessage(e))
  } finally {
    pwd.busy = false
  }
}

async function saveSelfPwd() {
  if (!selfPwd.old || selfPwd.next.length < 8) {
    message.warning('请填写原密码，新密码至少 8 位')
    return
  }
  selfPwd.busy = true
  try {
    await accountApi.changePassword(selfPwd.old, selfPwd.next)
    message.success('密码已修改，其他会话已撤销')
    selfPwd.old = ''
    selfPwd.next = ''
  } catch (e) {
    message.error('修改失败：' + errorMessage(e))
  } finally {
    selfPwd.busy = false
  }
}

async function revoke(id: string) {
  try {
    await accountApi.revokeSession(id)
    message.success('会话已下线')
    await load()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

async function revokeOthers() {
  try {
    await accountApi.revokeOthers()
    message.success('其他会话已下线')
    await load()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

async function unban() {
  if (!banIp.value.trim()) return
  try {
    await accountApi.unban(banIp.value.trim())
    message.success('已解除封禁')
    banIp.value = ''
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

const userColumns = computed<DataTableColumns<Row>>(() => [
  { title: '用户名', key: 'name', minWidth: 140 },
  {
    title: '角色',
    key: 'role',
    width: 160,
    render: (row) =>
      h(NSelect, {
        value: row.role,
        size: 'small',
        style: 'width: 120px',
        options: [
          { label: '管理员', value: 'admin' },
          { label: '只读', value: 'readonly' },
        ],
        onUpdateValue: (v: string) => changeRole(row, v),
      }),
  },
  {
    title: '状态',
    key: 'disabled',
    width: 100,
    render: (r) => h(NTag, { size: 'small', bordered: false, type: r.disabled ? 'error' : 'success' }, { default: () => (r.disabled ? '已禁用' : '正常') }),
  },
  { title: '创建时间', key: 'created', width: 170, render: (r) => formatTime(r.created) },
  { title: '最近登录', key: 'last_login', width: 170, render: (r) => formatTime(r.last_login) },
  {
    title: '操作',
    key: 'actions',
    width: 220,
    render: (row) =>
      h(NSpace, { size: 6 }, {
        default: () => [
          h(NButton, { size: 'tiny', secondary: true, onClick: () => openPwd(row) }, { icon: () => h(KeyRound, { size: 13 }), default: () => '改密' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => toggleUser(row) }, { default: () => (row.disabled ? '启用' : '禁用') }),
          h(
            NPopconfirm,
            { onPositiveClick: () => removeUser(row) },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
              default: () => `删除账号 ${row.name}？`,
            },
          ),
        ],
      }),
  },
])

const sessionColumns = computed<DataTableColumns<Row>>(() => [
  { title: '用户', key: 'user', width: 130 },
  { title: '来源 IP', key: 'ip', width: 140, render: (r) => h('span', { class: 'ws-mono' }, r.ip || '-') },
  { title: '浏览器', key: 'ua', minWidth: 220, render: (r) => r.ua || '-' },
  { title: '创建', key: 'created', width: 170, render: (r) => formatTime(r.created) },
  { title: '最后活动', key: 'last_seen', width: 170, render: (r) => formatTime(r.last_seen) },
  { title: '过期', key: 'expires', width: 170, render: (r) => formatTime(r.expires) },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NPopconfirm,
        { onPositiveClick: () => revoke(row.id) },
        {
          trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { default: () => '下线' }),
          default: () => `强制下线 ${row.user} 的该会话？`,
        },
      ),
  },
])

const eventColumns = computed<DataTableColumns<Row>>(() => [
  { title: '时间', key: 't', width: 180, render: (r) => formatTime(r.t) },
  { title: '用户', key: 'user', width: 140 },
  { title: '来源 IP', key: 'ip', width: 150, render: (r) => h('span', { class: 'ws-mono' }, r.ip || '-') },
  {
    title: '结果',
    key: 'ok',
    width: 100,
    render: (r) => h(NTag, { size: 'small', bordered: false, type: r.ok ? 'success' : 'error' }, { default: () => (r.ok ? '成功' : '失败') }),
  },
  { title: '原因', key: 'reason', minWidth: 200, render: (r) => r.reason || '-' },
])

onMounted(load)
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">账号管理</h1>
        <div class="ws-muted head-sub">管理面板账号、在线会话与登录记录。可在<router-link class="ws-link" to="/settings">设置</router-link>修改面板入口。</div>
      </div>
      <n-space>
        <n-button secondary @click="load">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button type="primary" @click="addUser.show = true">
          <template #icon><Plus :size="15" /></template>
          新增账号
        </n-button>
      </n-space>
    </div>

    <n-card :bordered="true" content-style="padding: 12px">
      <n-tabs type="line">
        <n-tab-pane name="users" tab="账号">
          <n-data-table :columns="userColumns" :data="users" :row-key="(r: Row) => r.id" size="small" />
        </n-tab-pane>

        <n-tab-pane name="sessions" tab="在线会话">
          <n-space style="margin-bottom: 10px">
            <n-button size="small" secondary @click="revokeOthers">下线其他会话</n-button>
            <n-input v-model:value="banIp" placeholder="解除封禁 IP" style="width: 200px" />
            <n-button size="small" secondary @click="unban">解除封禁</n-button>
          </n-space>
          <n-data-table :columns="sessionColumns" :data="sessions" :row-key="(r: Row) => r.id" size="small" />
        </n-tab-pane>

        <n-tab-pane name="events" tab="登录记录">
          <n-data-table :columns="eventColumns" :data="events" :row-key="(r: Row) => r._k" size="small" />
        </n-tab-pane>

        <n-tab-pane name="self" tab="修改我的密码">
          <n-form label-placement="top" style="max-width: 420px">
            <n-form-item label="当前密码">
              <n-input v-model:value="selfPwd.old" type="password" show-password-on="click" />
            </n-form-item>
            <n-form-item label="新密码（至少 8 位）">
              <n-input v-model:value="selfPwd.next" type="password" show-password-on="click" />
            </n-form-item>
            <n-button type="primary" :loading="selfPwd.busy" @click="saveSelfPwd">保存</n-button>
          </n-form>
        </n-tab-pane>
      </n-tabs>
    </n-card>

    <n-modal v-model:show="addUser.show" preset="card" title="新增账号" style="width: min(440px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="用户名">
          <n-input v-model:value="addUser.username" placeholder="登录用户名" />
        </n-form-item>
        <n-form-item label="密码（至少 8 位）">
          <n-input v-model:value="addUser.password" type="password" show-password-on="click" />
        </n-form-item>
        <n-form-item label="角色">
          <n-select
            v-model:value="addUser.role"
            :options="[
              { label: '管理员', value: 'admin' },
              { label: '只读', value: 'readonly' },
            ]"
          />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="addUser.show = false">取消</n-button>
          <n-button type="primary" :loading="addUser.busy" @click="createUser">创建</n-button>
        </n-space>
      </template>
    </n-modal>

    <n-modal v-model:show="pwd.show" preset="card" :title="`修改 ${pwd.name} 的密码`" style="width: min(420px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="新密码（至少 8 位）">
          <n-input v-model:value="pwd.value" type="password" show-password-on="click" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="pwd.show = false">取消</n-button>
          <n-button type="primary" :loading="pwd.busy" @click="savePwd">保存</n-button>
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
</style>

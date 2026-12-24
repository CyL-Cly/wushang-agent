<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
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
  NTabPane,
  NTabs,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, ShieldAlert, Plus, Trash2 } from 'lucide-vue-next'
import { securityApi } from '../../api/modules'
import { errorMessage } from '../../api/client'

const message = useMessage()
type Row = Record<string, any>

const initialTab = useRoute().query.tab
const tab = ref<string>(
  ['firewall', 'fail2ban', 'crypto', 'ssh', 'logins'].includes(String(initialTab)) ? String(initialTab) : 'scan',
)
const scan = ref<{ time: number; items: Row[]; high: number; medium: number } | null>(null)
const scanning = ref(false)
const overview = ref<Row | null>(null)
const firewall = ref<Row | null>(null)
const ssh = ref<Row | null>(null)
const sshLogins = ref<{ logins: string[]; failed: string[] }>({ logins: [], failed: [] })
const fail2ban = ref<Row | null>(null)
const busy = ref(false)

const rule = reactive({ action: 'allow', port: '', proto: 'any', from: '' })
const sshForm = reactive({ port: '22', permit_root_login: 'prohibit-password', password_auth: true, max_auth_tries: 6 })
const ban = reactive({ jail: 'sshd', ip: '', action: 'ban' })

// ------------------------- 加密策略 -------------------------
const cryptoState = ref<Row | null>(null)
const cryptoForm = reactive({ web: 'hybrid', ssh: 'pq', store: 'pq', password: '' })
const cryptoSaving = ref(false)

// Any relaxation from PQ-only, or switch to legacy, needs password verification.
const needsPassword = computed(() => {
  const cur = cryptoState.value || {}
  return (
    (cryptoForm.web === 'legacy' && cur.web !== 'legacy') ||
    (cur.web === 'pq' && cryptoForm.web === 'hybrid') ||
    (cryptoForm.ssh === 'legacy' && cur.ssh !== 'legacy') ||
    (cur.ssh === 'pq' && cryptoForm.ssh === 'hybrid') ||
    (cryptoForm.store === 'legacy' && cur.store !== 'legacy')
  )
})

async function loadCrypto() {
  try {
    const c = await securityApi.crypto()
    cryptoState.value = c
    cryptoForm.web = c.web || 'hybrid'
    cryptoForm.ssh = c.ssh || 'pq'
    cryptoForm.store = c.store || 'pq'
    cryptoForm.password = ''
  } catch (e) {
    message.error('读取加密策略失败：' + errorMessage(e))
  }
}

async function saveCrypto() {
  if (needsPassword.value && !cryptoForm.password) {
    message.warning('降级加密策略需要验证面板密码')
    return
  }
  cryptoSaving.value = true
  try {
    const r = await securityApi.saveCrypto({
      ...(cryptoForm.web !== cryptoState.value?.web ? { web: cryptoForm.web } : {}),
      ...(cryptoForm.ssh !== cryptoState.value?.ssh ? { ssh: cryptoForm.ssh } : {}),
      ...(cryptoForm.store !== cryptoState.value?.store ? { store: cryptoForm.store } : {}),
      ...(needsPassword.value ? { password: cryptoForm.password } : {}),
    })
    cryptoState.value = r
    cryptoForm.password = ''
    const applied = r.applied || {}
    const notes: string[] = []
    if (applied.web_sites_rendered != null) notes.push(`已重写 ${applied.web_sites_rendered} 个站点配置`)
    if (applied.web_site_failures?.length) notes.push(`${applied.web_site_failures.length} 个站点重写失败`)
    if (applied.panel_listener_pending) notes.push('面板 TLS 等待重新绑定')
    if (applied.panel_listener_warning) notes.push(applied.panel_listener_warning)
    if (applied.web_sites_warning) notes.push(applied.web_sites_warning)
    if (applied.ssh_kex) notes.push(`SSH KexAlgorithms=${applied.ssh_kex}`)
    const pending = applied.panel_listener_pending || applied.web_site_failures?.length ||
      r.panel_listener_policy_applied === false || r.ssh_policy_applied === false
    if (pending) {
      message.warning('策略已保存，但有项目尚未验证生效：' + notes.join('；'))
    } else {
      message.success(notes.length ? '加密策略已更新：' + notes.join('；') : '加密策略已更新')
    }
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    cryptoSaving.value = false
  }
}

async function loadAll() {
  try {
    const [ov, fw, sh, f2b] = await Promise.all([
      securityApi.overview(),
      securityApi.firewall(),
      securityApi.ssh(),
      securityApi.fail2ban(),
    ])
    overview.value = ov
    firewall.value = fw
    ssh.value = sh
    fail2ban.value = f2b
    sshForm.port = sh.port || '22'
    sshForm.permit_root_login = ['yes', 'no', 'prohibit-password'].includes(sh.permit_root_login) ? sh.permit_root_login : 'prohibit-password'
    sshForm.password_auth = sh.password_auth === 'yes'
    sshForm.max_auth_tries = Number(sh.max_auth_tries || 6)
  } catch (e) {
    message.error('读取安全状态失败：' + errorMessage(e))
  }
}

async function runScan() {
  scanning.value = true
  try {
    scan.value = await securityApi.scan()
  } catch (e) {
    message.error('检查失败：' + errorMessage(e))
  } finally {
    scanning.value = false
  }
}

async function loadLogins() {
  try {
    sshLogins.value = await securityApi.sshLogins()
  } catch (e) {
    message.error('读取登录记录失败：' + errorMessage(e))
  }
}

async function addRule() {
  if (!rule.port.trim() && !rule.from.trim()) {
    message.warning('请填写端口或来源 IP')
    return
  }
  busy.value = true
  try {
    firewall.value = await securityApi.addRule({ ...rule })
    message.success('规则已添加')
    rule.port = ''
    rule.from = ''
  } catch (e) {
    message.error('添加失败：' + errorMessage(e))
  } finally {
    busy.value = false
  }
}

async function deleteRule(num: number) {
  busy.value = true
  try {
    firewall.value = await securityApi.deleteRule(num)
    message.success('规则已删除')
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  } finally {
    busy.value = false
  }
}

async function toggleFirewall(enable: boolean) {
  busy.value = true
  try {
    firewall.value = await securityApi.toggleFirewall(enable)
    message.success(enable ? '防火墙已开启' : '防火墙已关闭')
    await loadAll()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  } finally {
    busy.value = false
  }
}

async function setDefault(policy: string) {
  busy.value = true
  try {
    firewall.value = await securityApi.defaultPolicy(policy)
    message.success('默认入站策略已更新')
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  } finally {
    busy.value = false
  }
}

async function saveSsh() {
  busy.value = true
  try {
    const r = await securityApi.saveSsh({
      port: sshForm.port,
      permit_root_login: sshForm.permit_root_login,
      password_auth: sshForm.password_auth,
      max_auth_tries: sshForm.max_auth_tries,
    })
    message.success(r.reloaded ? 'SSH 配置已保存并重载' : '配置已保存，但服务重载失败，请在终端手动重载')
    await loadAll()
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    busy.value = false
  }
}

async function runFail2ban() {
  if (!ban.ip.trim()) {
    message.warning('请填写 IP')
    return
  }
  busy.value = true
  try {
    await securityApi.fail2banAction(ban.jail, ban.ip.trim(), ban.action as 'ban' | 'unban')
    message.success('操作完成')
    ban.ip = ''
    fail2ban.value = await securityApi.fail2ban()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  } finally {
    busy.value = false
  }
}

const ruleColumns = computed<DataTableColumns<Row>>(() => [
  { title: '#', key: 'num', width: 70 },
  { title: '目标', key: 'to', minWidth: 180 },
  {
    title: '动作',
    key: 'action',
    width: 130,
    render: (r) => h(NTag, { size: 'small', bordered: false, type: String(r.action).startsWith('ALLOW') ? 'success' : 'error' }, { default: () => r.action }),
  },
  { title: '来源', key: 'from', minWidth: 180 },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NPopconfirm,
        { onPositiveClick: () => deleteRule(row.num) },
        {
          trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
          default: () => `删除规则 #${row.num}？`,
        },
      ),
  },
])

const jailColumns = computed<DataTableColumns<Row>>(() => [
  { title: 'Jail', key: 'name', minWidth: 140 },
  { title: '当前失败', key: 'currently_failed', width: 110, render: (r) => r.currently_failed || '0' },
  { title: '累计失败', key: 'total_failed', width: 110, render: (r) => r.total_failed || '0' },
  { title: '当前封禁', key: 'currently_banned', width: 110, render: (r) => r.currently_banned || '0' },
  { title: '已封禁 IP', key: 'banned_ips', minWidth: 220, render: (r) => r.banned_ips || '-' },
])

const levelType = (level: string) =>
  (({ high: 'error', medium: 'warning', low: 'info', ok: 'success' } as Record<string, string>)[level] || 'info') as
    | 'error'
    | 'warning'
    | 'info'
    | 'success'

const levelLabel = (level: string) =>
  ({ high: '高风险', medium: '中风险', low: '低风险', ok: '正常' } as Record<string, string>)[level] || level

onMounted(async () => {
  await loadAll()
  await runScan()
  await loadCrypto()
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">安全中心</h1>
        <div class="ws-muted head-sub">防火墙、SSH、Fail2Ban 与安全基线检查；高风险操作均先做配置校验。</div>
      </div>
      <n-space>
        <n-button secondary @click="loadAll">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button type="primary" :loading="scanning" @click="runScan">
          <template #icon><ShieldAlert :size="15" /></template>
          一键安全检查
        </n-button>
      </n-space>
    </div>

    <n-card v-if="overview" :bordered="true" size="small" style="margin-bottom: 12px">
      <div class="ov-bar">
        <span>防火墙：<router-link v-if="!overview.firewall_installed" class="ws-link" to="/software?app=ufw">去安装 UFW</router-link><template v-else>{{ overview.firewall_active ? '已开启' : '未开启' }}</template></span>
        <span>SSH 端口：{{ overview.ssh_port }}</span>
        <span>Root 登录：{{ overview.ssh_permit_root_login }}</span>
        <span>密码登录：{{ overview.ssh_password_auth }}</span>
        <span>Fail2Ban：<router-link v-if="fail2ban && !fail2ban.installed" class="ws-link" to="/software?app=fail2ban">去安装 Fail2Ban</router-link><template v-else>{{ overview.fail2ban_active ? '运行中' : '未运行' }}</template></span>
      </div>
    </n-card>

    <n-card :bordered="true" content-style="padding: 12px">
      <n-tabs
        v-model:value="tab"
        type="line"
        @update:value="(v: string) => { if (v === 'logins') loadLogins(); if (v === 'crypto') loadCrypto() }"
      >
        <n-tab-pane name="scan" tab="安全检查">
          <n-alert v-if="scan" :type="scan.high ? 'error' : scan.medium ? 'warning' : 'success'" :show-icon="true" style="margin-bottom: 10px">
            高风险 {{ scan.high }} 项 · 中风险 {{ scan.medium }} 项
          </n-alert>
          <div v-for="item in scan?.items || []" :key="item.id" class="scan-item">
            <div class="scan-head">
              <n-tag size="small" :bordered="false" :type="levelType(item.level)">{{ levelLabel(item.level) }}</n-tag>
              <span class="scan-title">{{ item.title }}</span>
              <span class="ws-muted">{{ item.detail }}</span>
            </div>
            <div v-if="item.advice" class="ws-muted scan-advice">建议：{{ item.advice }}</div>
          </div>
        </n-tab-pane>

        <n-tab-pane name="firewall" tab="防火墙">
          <n-alert v-if="firewall && !firewall.installed" type="warning" :show-icon="true">
            未安装 UFW。<router-link class="ws-link" to="/software?app=ufw">去安装 UFW</router-link>
          </n-alert>
          <template v-else-if="firewall">
            <div class="fw-head">
              <span>状态：{{ firewall.active ? '已开启' : '未开启' }}</span>
              <span>默认入站策略：{{ firewall.default || '-' }}</span>
              <n-space>
                <n-button size="small" :loading="busy" @click="toggleFirewall(!firewall.active)">
                  {{ firewall.active ? '关闭防火墙' : '开启防火墙' }}
                </n-button>
                <n-select
                  size="small"
                  style="width: 170px"
                  placeholder="修改默认策略"
                  :options="[
                    { label: '默认拒绝入站', value: 'deny' },
                    { label: '默认允许入站', value: 'allow' },
                    { label: '默认拒绝并返回', value: 'reject' },
                  ]"
                  @update:value="setDefault"
                />
              </n-space>
            </div>
            <n-alert type="warning" :show-icon="true" style="margin: 10px 0">
              开启防火墙前请确认已放行 SSH 端口与面板端口，否则会失去服务器访问能力。
            </n-alert>
            <n-form label-placement="left" label-width="80" style="margin-bottom: 10px">
              <div class="rule-form">
                <n-form-item label="动作">
                  <n-select
                    v-model:value="rule.action"
                    style="width: 120px"
                    :options="[
                      { label: '允许', value: 'allow' },
                      { label: '拒绝', value: 'deny' },
                      { label: '限制', value: 'limit' },
                      { label: '拒绝并返回', value: 'reject' },
                    ]"
                  />
                </n-form-item>
                <n-form-item label="端口">
                  <n-input v-model:value="rule.port" placeholder="80 或 8000:8010" style="width: 150px" />
                </n-form-item>
                <n-form-item label="协议">
                  <n-select
                    v-model:value="rule.proto"
                    style="width: 110px"
                    :options="[
                      { label: '任意', value: 'any' },
                      { label: 'TCP', value: 'tcp' },
                      { label: 'UDP', value: 'udp' },
                    ]"
                  />
                </n-form-item>
                <n-form-item label="来源">
                  <n-input v-model:value="rule.from" placeholder="留空表示所有来源" style="width: 180px" />
                </n-form-item>
                <n-button type="primary" :loading="busy" @click="addRule">
                  <template #icon><Plus :size="14" /></template>
                  添加规则
                </n-button>
              </div>
            </n-form>
            <n-data-table :columns="ruleColumns" :data="firewall.rules || []" :row-key="(r: Row) => r.num" size="small" />
          </template>
        </n-tab-pane>

        <n-tab-pane name="ssh" tab="SSH">
          <n-alert type="info" :show-icon="true" style="margin-bottom: 10px">
            修改端口或关闭密码登录前，请先确认已有可用的公钥登录方式；保存时会自动校验配置，校验失败会恢复原配置。
          </n-alert>
          <n-form label-placement="top" style="max-width: 460px">
            <n-form-item label="SSH 端口">
              <n-input v-model:value="sshForm.port" />
            </n-form-item>
            <n-form-item label="Root 登录策略">
              <n-select
                v-model:value="sshForm.permit_root_login"
                :options="[
                  { label: '禁止 root 登录', value: 'no' },
                  { label: '仅允许密钥（prohibit-password）', value: 'prohibit-password' },
                  { label: '允许（含密码）', value: 'yes' },
                ]"
              />
            </n-form-item>
            <n-form-item label="允许密码登录">
              <n-switch v-model:value="sshForm.password_auth" />
            </n-form-item>
            <n-form-item label="最大尝试次数">
              <n-input-number v-model:value="sshForm.max_auth_tries" :min="1" :max="10" />
            </n-form-item>
            <n-button type="primary" :loading="busy" @click="saveSsh">保存并重载 SSH</n-button>
          </n-form>
          <div class="ws-muted" style="margin-top: 12px">配置文件：{{ ssh?.config_path }}</div>
        </n-tab-pane>

        <n-tab-pane name="fail2ban" tab="Fail2Ban">
          <n-alert v-if="fail2ban && !fail2ban.installed" type="warning" :show-icon="true">
            未安装 Fail2Ban。<router-link class="ws-link" to="/software?app=fail2ban">去安装 Fail2Ban</router-link>
          </n-alert>
          <template v-else-if="fail2ban">
            <div class="fw-head">
              <span>状态：{{ fail2ban.active ? '运行中' : '未运行' }}</span>
            </div>
            <div class="rule-form" style="margin: 10px 0">
              <n-input v-model:value="ban.jail" placeholder="jail 名称" style="width: 140px" />
              <n-input v-model:value="ban.ip" placeholder="IP 地址" style="width: 200px" />
              <n-select
                v-model:value="ban.action"
                style="width: 120px"
                :options="[
                  { label: '封禁', value: 'ban' },
                  { label: '解封', value: 'unban' },
                ]"
              />
              <n-button type="primary" :loading="busy" @click="runFail2ban">执行</n-button>
            </div>
            <n-data-table :columns="jailColumns" :data="fail2ban.jails || []" :row-key="(r: Row) => r.name" size="small" />
          </template>
        </n-tab-pane>

        <n-tab-pane name="crypto" tab="加密策略">
          <n-alert type="info" :show-icon="true" style="margin-bottom: 10px">
            Web（浏览器访问的站点与面板）默认保留经典算法以兼容旧客户端；SSH 与应用商店默认只使用后量子算法。把任一项改回「仅经典算法」属于降级，需要验证面板密码。
          </n-alert>
          <div v-if="cryptoState" class="crypto-caps">
            <span>OpenSSL：{{ cryptoState.openssl_version }}</span>
            <span>TLS 混合密钥交换：{{ cryptoState.capabilities?.tls_hybrid_group ? '支持' : '不支持（需 OpenSSL 3.5+）' }}</span>
            <span>ML-DSA 验签：{{ cryptoState.capabilities?.ml_dsa ? '支持' : '不支持（需 OpenSSL 3.5+）' }}</span>
            <span>SSH 后量子密钥交换：{{ cryptoState.capabilities?.ssh_pq_kex ? '支持' : '不支持' }}</span>
            <span>Web 服务器 TLS 库：{{ cryptoState.web_server?.pq_groups ? '支持混合组' : '不支持（需 OpenSSL 3.5+）' }}</span>
          </div>
          <n-alert
            v-if="cryptoState?.capabilities && !cryptoState.capabilities.ssh_pq_kex"
            type="warning"
            :show-icon="true"
            style="margin: 10px 0"
          >
            {{ cryptoState.capabilities.ssh_pq_kex_reason || '当前 OpenSSH 不支持后量子密钥交换' }}
          </n-alert>
          <n-alert v-if="cryptoState?.panel_listener_policy_applied === false" type="warning" style="margin: 10px 0">
            面板 TLS 尚未生效：请求 {{ cryptoState.web }}，实际 {{ cryptoState.panel_listener_effective }}。
          </n-alert>
          <n-alert v-if="cryptoState?.ssh_policy_applied === false" type="warning" style="margin: 10px 0">
            SSH 策略尚未验证生效：{{ cryptoState.ssh_effective_kex || 'unknown' }}
          </n-alert>
          <n-form label-placement="left" label-width="150" style="margin-top: 10px">
            <n-form-item label="Web（站点与面板）">
              <n-select
                v-model:value="cryptoForm.web"
                style="width: 340px"
                :options="[
                  { label: '混合：后量子优先 + 经典兼容（默认）', value: 'hybrid' },
                  { label: '仅后量子：关闭经典算法（可能断开旧客户端）', value: 'pq' },
                  { label: '仅经典算法（非安全，需密码验证）', value: 'legacy' },
                ]"
              />
            </n-form-item>
            <n-form-item label="SSH 密钥交换">
              <n-select
                v-model:value="cryptoForm.ssh"
                style="width: 340px"
                :options="[
                  { label: '仅后量子混合算法（默认）', value: 'pq' },
                  { label: '混合：后量子优先 + 经典兼容（需密码验证）', value: 'hybrid' },
                  { label: '仅经典算法（非安全，需密码验证）', value: 'legacy' },
                ]"
              />
            </n-form-item>
            <n-form-item label="应用商店签名">
              <n-select
                v-model:value="cryptoForm.store"
                style="width: 340px"
                :options="[
                  { label: '强制后量子签名（Ed25519 + ML-DSA，默认）', value: 'pq' },
                  { label: '仅经典签名（非安全，需密码验证）', value: 'legacy' },
                ]"
              />
            </n-form-item>
            <n-form-item v-if="needsPassword" label="面板密码">
              <n-input
                v-model:value="cryptoForm.password"
                type="password"
                show-password-on="click"
                placeholder="降级加密策略需要验证当前管理员密码"
                style="width: 340px"
              />
            </n-form-item>
          </n-form>
          <n-space>
            <n-button type="primary" :loading="cryptoSaving" @click="saveCrypto">保存加密策略</n-button>
            <n-button quaternary @click="loadCrypto">重新读取</n-button>
          </n-space>
          <div v-if="cryptoState?.ssh_kex" class="ws-muted" style="margin-top: 12px">
            请求的 SSH KexAlgorithms：{{ cryptoState.ssh_kex }}
          </div>
        </n-tab-pane>

        <n-tab-pane name="logins" tab="登录记录">
          <n-button size="small" secondary style="margin-bottom: 10px" @click="loadLogins">刷新</n-button>
          <h4 class="sub">成功登录（last）</h4>
          <pre class="log-box">{{ sshLogins.logins.join('\n') || '暂无记录' }}</pre>
          <h4 class="sub">失败尝试</h4>
          <pre class="log-box">{{ sshLogins.failed.join('\n') || '暂无记录' }}</pre>
        </n-tab-pane>
      </n-tabs>
    </n-card>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.ov-bar,
.fw-head,
.crypto-caps {
  display: flex;
  align-items: center;
  gap: 18px;
  flex-wrap: wrap;
  font-size: 13px;
  color: var(--ws-text-2);
}
.rule-form {
  display: flex;
  align-items: flex-end;
  gap: 10px;
  flex-wrap: wrap;
}
.scan-item {
  padding: 10px 0;
  border-bottom: 1px solid var(--ws-border);
}
.scan-head {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.scan-title {
  font-weight: 500;
}
.scan-advice {
  font-size: 12px;
  margin-top: 4px;
}
.sub {
  margin: 12px 0 6px;
  font-size: 13px;
  color: var(--ws-text-2);
}
.log-box {
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  padding: 10px;
  font-size: 12px;
  max-height: 300px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>

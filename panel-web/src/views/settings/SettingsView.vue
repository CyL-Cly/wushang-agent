<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import {
  NAlert,
  NButton,
  NCard,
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
  useMessage,
} from 'naive-ui'
import { RefreshCw, Copy, Shuffle } from 'lucide-vue-next'
import { accountApi, settingsApi } from '../../api/modules'
import { errorMessage } from '../../api/client'

const message = useMessage()

const form = reactive<Record<string, any>>({
  panel_name: '',
  panel_bind: '',
  panel_port: 8888,
  panel_ipv6: '1',
  panel_https: '1',
  panel_domain: '',
  panel_cert_file: '',
  panel_key_file: '',
  webserver: 'auto',
  panel_allowed_ips: '',
  panel_trusted_proxies: '',
  session_timeout: 86400,
  session_idle: 3600,
  password_min_len: 10,
  password_complexity: '1',
  login_max_fail: 5,
  login_window: 300,
  login_ban_sec: 900,
  mail_smtp: '',
  mail_port: 465,
  mail_user: '',
  mail_pass: '',
  mail_to: '',
  mail_tls: '1',
})
const mailPassSet = ref(false)
const entry = ref('')
const entryInput = ref('')
const saving = ref(false)

const boolKeys = ['panel_ipv6', 'panel_https', 'password_complexity', 'mail_tls']
const numKeys = ['panel_port', 'session_timeout', 'session_idle', 'password_min_len', 'login_max_fail', 'login_window', 'login_ban_sec', 'mail_port']

async function load() {
  try {
    const [s, e] = await Promise.all([settingsApi.get(), accountApi.entry()])
    for (const [k, v] of Object.entries(s)) {
      if (k.endsWith('_set')) continue
      if (boolKeys.includes(k)) form[k] = v === '0' ? '0' : '1'
      else if (numKeys.includes(k)) form[k] = Number(v || 0)
      else form[k] = v ?? ''
    }
    if (!form.panel_https) form.panel_https = '1'
    mailPassSet.value = !!s.mail_pass_set
    form.mail_pass = ''
    entry.value = e.entry || ''
    entryInput.value = ''
  } catch (err) {
    message.error('读取设置失败：' + errorMessage(err))
  }
}

async function save() {
  saving.value = true
  try {
    const body: Record<string, any> = {}
    for (const k of Object.keys(form)) {
      if (k === 'mail_pass') {
        if (form.mail_pass) body.mail_pass = form.mail_pass
        continue
      }
      body[k] = form[k]
    }
    const r = await settingsApi.save(body)
    message.success(r.rebind ? '已保存，面板正在按新配置重新监听' : '设置已保存')
    await load()
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    saving.value = false
  }
}

async function applyEntry() {
  if (!entryInput.value.trim()) return
  try {
    await accountApi.setEntry({ entry: entryInput.value.trim() })
    message.success('安全入口已修改，旧地址立即失效，全部会话已退出')
    await load()
  } catch (e) {
    message.error('修改失败：' + errorMessage(e))
  }
}

async function resetEntry() {
  try {
    await accountApi.setEntry({ reset: true })
    message.success('已重新生成随机安全入口，全部会话已退出')
    await load()
  } catch (e) {
    message.error('重置失败：' + errorMessage(e))
  }
}

function copyEntry() {
  const url = `${location.origin}/${entry.value}/`
  navigator.clipboard?.writeText(url)
  message.success('面板地址已复制')
}

onMounted(load)
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">设置</h1>
        <div class="ws-muted head-sub">设置面板网络、安全入口与通知。可管理<router-link class="ws-link" to="/accounts">登录账号</router-link>，或在修改前<router-link class="ws-link" to="/backup">备份配置</router-link>。</div>
      </div>
      <n-space>
        <n-button secondary @click="load">
          <template #icon><RefreshCw :size="15" /></template>
          重新读取
        </n-button>
        <n-button type="primary" :loading="saving" @click="save">保存设置</n-button>
      </n-space>
    </div>

    <n-card :bordered="true" content-style="padding: 12px">
      <n-tabs type="line">
        <n-tab-pane name="basic" tab="基础">
          <n-form label-placement="top" style="max-width: 620px">
            <n-form-item label="面板名称">
              <n-input v-model:value="form.panel_name" />
            </n-form-item>
            <n-form-item label="监听地址">
              <n-input v-model:value="form.panel_bind" placeholder="0.0.0.0" />
            </n-form-item>
            <n-form-item label="监听端口">
              <n-input-number v-model:value="form.panel_port" :min="1" :max="65535" style="width: 180px" />
            </n-form-item>
            <n-form-item label="启用 HTTPS" feedback="关闭后仅允许本机通过 127.0.0.1 或 ::1 访问">
              <n-switch :value="form.panel_https === '1'" @update:value="(v: boolean) => (form.panel_https = v ? '1' : '0')" />
            </n-form-item>
            <n-form-item label="启用 IPv6 监听" feedback="默认开启：监听地址为 0.0.0.0 时使用双栈监听，IPv4 与 IPv6 均可访问；关闭后仅监听 IPv4">
              <n-switch :value="form.panel_ipv6 === '1'" @update:value="(v: boolean) => (form.panel_ipv6 = v ? '1' : '0')" />
            </n-form-item>
            <n-form-item label="绑定域名（可选，访问面板时需使用该域名）">
              <n-input v-model:value="form.panel_domain" placeholder="panel.example.com" />
            </n-form-item>
            <n-form-item label="面板证书文件（留空使用自签名证书）">
              <n-input v-model:value="form.panel_cert_file" placeholder="/www/server/wushang/certs/fullchain.pem" />
            </n-form-item>
            <n-form-item label="面板私钥文件">
              <n-input v-model:value="form.panel_key_file" placeholder="/www/server/wushang/certs/privkey.pem" />
            </n-form-item>
            <n-form-item label="默认 Web 服务器">
              <n-select
                v-model:value="form.webserver"
                style="width: 220px"
                :options="[
                  { label: '自动选择', value: 'auto' },
                  { label: 'OpenResty', value: 'openresty' },
                  { label: 'Nginx', value: 'nginx' },
                ]"
              />
            </n-form-item>
          </n-form>
        </n-tab-pane>

        <n-tab-pane name="entry" tab="安全入口">
          <n-alert type="warning" :show-icon="true" style="margin-bottom: 12px">
            修改或重置入口后，旧地址立即失效，所有会话会被强制退出，请先确认新入口可用。忘记入口时可执行 <code>wushang-agent info</code> 或 <code>wushang-agent reset-entry</code> 恢复。
          </n-alert>
          <div class="entry-row">
            <span class="ws-muted">当前入口</span>
            <span class="ws-mono">{{ entry || '（未生成）' }}</span>
            <n-button size="small" quaternary @click="copyEntry">
              <template #icon><Copy :size="14" /></template>
              复制地址
            </n-button>
          </div>
          <n-space style="margin-top: 12px">
            <n-input v-model:value="entryInput" placeholder="自定义入口（仅字母数字，8-64 位）" style="width: 320px" />
            <n-button type="primary" secondary @click="applyEntry">设置入口</n-button>
            <n-popconfirm @positive-click="resetEntry">
              <template #trigger>
                <n-button type="warning" quaternary>
                  <template #icon><Shuffle :size="14" /></template>
                  随机重置
                </n-button>
              </template>
              重新生成随机安全入口并退出所有会话？
            </n-popconfirm>
          </n-space>
        </n-tab-pane>

        <n-tab-pane name="access" tab="访问与登录">
          <n-form label-placement="top" style="max-width: 620px">
            <n-form-item label="授权 IP（多个用换行或逗号分隔，留空不限制）">
              <n-input v-model:value="form.panel_allowed_ips" type="textarea" :rows="3" />
            </n-form-item>
            <n-form-item label="可信反向代理 IP">
              <n-input v-model:value="form.panel_trusted_proxies" type="textarea" :rows="2" />
            </n-form-item>
            <n-form-item label="会话有效期（秒）">
              <n-input-number v-model:value="form.session_timeout" :min="300" style="width: 200px" />
            </n-form-item>
            <n-form-item label="空闲超时（秒）">
              <n-input-number v-model:value="form.session_idle" :min="60" style="width: 200px" />
            </n-form-item>
            <n-form-item label="密码最小长度">
              <n-input-number v-model:value="form.password_min_len" :min="8" :max="64" style="width: 200px" />
            </n-form-item>
            <n-form-item label="要求密码复杂度">
              <n-switch :value="form.password_complexity === '1'" @update:value="(v: boolean) => (form.password_complexity = v ? '1' : '0')" />
            </n-form-item>
            <n-form-item label="登录失败次数上限">
              <n-input-number v-model:value="form.login_max_fail" :min="1" :max="100" style="width: 200px" />
            </n-form-item>
            <n-form-item label="统计窗口（秒）">
              <n-input-number v-model:value="form.login_window" :min="30" style="width: 200px" />
            </n-form-item>
            <n-form-item label="封禁时长（秒）">
              <n-input-number v-model:value="form.login_ban_sec" :min="60" style="width: 200px" />
            </n-form-item>
          </n-form>
        </n-tab-pane>

        <n-tab-pane name="mail" tab="邮件通知">
          <n-form label-placement="top" style="max-width: 620px">
            <n-form-item label="SMTP 服务器">
              <n-input v-model:value="form.mail_smtp" placeholder="smtp.example.com" />
            </n-form-item>
            <n-form-item label="SMTP 端口">
              <n-input-number v-model:value="form.mail_port" :min="1" :max="65535" style="width: 180px" />
            </n-form-item>
            <n-form-item label="登录账号">
              <n-input v-model:value="form.mail_user" />
            </n-form-item>
            <n-form-item :label="mailPassSet ? '密码（已设置，留空保持不变）' : '密码'">
              <n-input v-model:value="form.mail_pass" type="password" show-password-on="click" />
            </n-form-item>
            <n-form-item label="收件地址">
              <n-input v-model:value="form.mail_to" placeholder="admin@example.com" />
            </n-form-item>
            <n-form-item label="启用 TLS">
              <n-switch :value="form.mail_tls === '1'" @update:value="(v: boolean) => (form.mail_tls = v ? '1' : '0')" />
            </n-form-item>
          </n-form>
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
.entry-row {
  display: flex;
  align-items: center;
  gap: 12px;
  font-size: 13px;
}
</style>

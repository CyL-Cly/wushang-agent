<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue'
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
  NModal,
  NPopconfirm,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSwitch,
  NTabs,
  NTabPane,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Plus, Settings2, Trash2, Power, RotateCw } from 'lucide-vue-next'
import { certApi, siteApi, webserverApi, type Certificate, type ConfigRevision, type Site } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'
import { useThemeStore } from '../../stores/theme'
import CodeEditor from '../../components/CodeEditor.vue'

const message = useMessage()
const theme = useThemeStore()

const web = ref<Record<string, any> | null>(null)
const sites = useAsync(() => siteApi.list())

const creator = reactive({
  show: false,
  saving: false,
  type: 'static',
  name: '',
  domains: '',
  root: '',
  proxyTarget: '',
  remark: '',
  createDns: false,
  dnsSource: 'public4' as 'public4' | 'public6' | 'manual',
  dnsIp: '',
  dnsLoading: false,
  dnsError: '',
})

const dnsWarnings = ref<string[]>([])
let dnsRequest = 0
async function detectDnsIp() {
  const request = ++dnsRequest
  creator.dnsIp = ''
  creator.dnsError = ''
  creator.dnsLoading = false
  if (!creator.show || !creator.createDns || creator.dnsSource === 'manual') return
  creator.dnsLoading = true
  try {
    const { ip } = await siteApi.dnsIp(creator.dnsSource)
    if (request === dnsRequest) creator.dnsIp = ip
  } catch (e) {
    if (request === dnsRequest) creator.dnsError = errorMessage(e)
  } finally {
    if (request === dnsRequest) creator.dnsLoading = false
  }
}
watch(() => [creator.show, creator.createDns, creator.dnsSource], detectDnsIp)
const dnsReady = computed(() => !creator.createDns || (!creator.dnsLoading && !!creator.dnsIp.trim()))

const detail = reactive({
  show: false,
  tab: 'basic',
  site: null as Site | null,
  loading: false,
  form: { domains: '', root: '', proxyTarget: '', remark: '', forceHttps: false, waf: false },
  config: { content: '', path: '', custom: false },
  configHistory: [] as ConfigRevision[],
  revision: { show: false, ts: 0, content: '' },
  logs: { access: [] as string[], error: [] as string[] },
  stats: null as Record<string, any> | null,
  ssl: null as Record<string, any> | null,
  certs: [] as Certificate[],
  deployCertId: null as number | null,
})

async function loadWeb() {
  try {
    web.value = await siteApi.webInfo()
  } catch (e) {
    message.error('获取 Web 服务器信息失败：' + errorMessage(e))
  }
}

function openCreate() {
  creator.type = 'static'
  creator.name = ''
  creator.domains = ''
  creator.root = ''
  creator.proxyTarget = ''
  creator.remark = ''
  creator.createDns = false
  creator.dnsSource = 'public4'
  creator.dnsIp = ''
  creator.show = true
}

async function submitCreate() {
  if (!dnsReady.value || creator.saving) return
  const domains = creator.domains
    .split('\n')
    .map((d) => d.trim())
    .filter(Boolean)
  if (!domains.length) {
    message.warning('请填写至少一个域名')
    return
  }
  creator.saving = true
  try {
    const r = await siteApi.create({
      type: creator.type,
      name: creator.name,
      domains,
      root: creator.root,
      proxy_target: creator.proxyTarget,
      remark: creator.remark,
      create_dns: creator.createDns,
      dns_ip: creator.createDns ? creator.dnsIp.trim() : '',
    })
    const dns = r.dns
    dnsWarnings.value = dns?.errors || []
    const summary = dns ? `站点已创建，新增 ${dns.count} 条解析，${dns.existing?.length || 0} 条已指向目标地址` : '站点已创建'
    if (dnsWarnings.value.length) message.warning(summary + '，部分解析需要处理')
    else message.success(summary)
    creator.show = false
    await sites.run()
  } catch (e) {
    message.error('创建失败：' + errorMessage(e))
  } finally {
    creator.saving = false
  }
}

async function openDetail(row: Site) {
  detail.show = true
  detail.tab = 'basic'
  detail.site = row
  detail.loading = true
  detail.form = {
    domains: (row.domains || []).join('\n'),
    root: row.root || '',
    proxyTarget: row.proxy_target || '',
    remark: row.remark || '',
    forceHttps: !!row.force_https,
    waf: !!row.waf,
  }
  try {
    detail.site = await siteApi.detail(row.id)
  } catch (e) {
    message.error('加载站点失败：' + errorMessage(e))
  } finally {
    detail.loading = false
  }
  if (detail.tab === 'basic') await loadTab('basic')
}

async function loadTab(tab: string) {
  if (!detail.site) return
  const id = detail.site.id
  try {
    if (tab === 'config') {
      const c = await siteApi.config(id)
      detail.config = c
      try {
        detail.configHistory = (await webserverApi.siteConfigHistory(id)).items
      } catch {
        detail.configHistory = []
      }
    } else if (tab === 'logs') {
      const [a, e] = await Promise.all([siteApi.logs(id, 'access', 300), siteApi.logs(id, 'error', 300)])
      detail.logs = { access: a.lines, error: e.lines }
    } else if (tab === 'stats') {
      detail.stats = await siteApi.stats(id)
    } else if (tab === 'ssl') {
      const [ssl, certs] = await Promise.all([siteApi.ssl(id), certApi.list({ status: 'issued' })])
      detail.ssl = ssl
      detail.certs = certs
    }
  } catch (e) {
    message.error('加载失败：' + errorMessage(e))
  }
}

async function saveBasic() {
  if (!detail.site) return
  try {
    const updated = await siteApi.update(detail.site.id, {
      domains: detail.form.domains
        .split('\n')
        .map((d) => d.trim())
        .filter(Boolean),
      root: detail.form.root,
      proxy_target: detail.form.proxyTarget,
      remark: detail.form.remark,
      force_https: detail.form.forceHttps,
      waf: detail.form.waf,
    })
    detail.site = updated
    message.success('站点设置已保存并重载配置')
    await sites.run()
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  }
}

async function saveConfig() {
  if (!detail.site) return
  try {
    await siteApi.saveConfig(detail.site.id, { content: detail.config.content })
    message.success('自定义配置已保存并重载')
    await loadTab('config')
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  }
}

async function resetConfig() {
  if (!detail.site) return
  try {
    await siteApi.saveConfig(detail.site.id, { reset: true })
    message.success('已恢复为面板自动生成的配置')
    await loadTab('config')
  } catch (e) {
    message.error('恢复失败：' + errorMessage(e))
  }
}

async function viewRevision(ts: number) {
  if (!detail.site) return
  try {
    const r = await webserverApi.siteConfigRevision(detail.site.id, ts)
    detail.revision = { show: true, ts: r.ts, content: r.content }
  } catch (e) {
    message.error('读取历史版本失败：' + errorMessage(e))
  }
}

async function restoreRevision(ts: number) {
  if (!detail.site) return
  try {
    await webserverApi.restoreSiteConfig(detail.site.id, ts)
    message.success('已恢复该版本并重载服务')
    detail.revision.show = false
    await loadTab('config')
  } catch (e) {
    message.error('恢复失败：' + errorMessage(e))
  }
}

async function clearLogs() {
  if (!detail.site) return
  try {
    await siteApi.action(detail.site.id, 'clear_log')
    message.success('日志已清空')
    await loadTab('logs')
  } catch (e) {
    message.error('清空失败：' + errorMessage(e))
  }
}

async function deployCert() {
  if (!detail.site || !detail.deployCertId) return
  try {
    await certApi.deploy(detail.deployCertId, { site_id: detail.site.id })
    message.success('证书已部署到该站点')
    await loadTab('ssl')
  } catch (e) {
    message.error('部署失败：' + errorMessage(e))
  }
}

async function turnOffSsl() {
  if (!detail.site) return
  try {
    await siteApi.setSsl(detail.site.id, { mode: 'off' })
    message.success('已关闭 HTTPS')
    await loadTab('ssl')
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

async function act(row: Site, action: string) {
  try {
    await siteApi.action(row.id, action)
    message.success('操作已完成')
    await sites.run()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  }
}

const columns = computed<DataTableColumns<Site>>(() => [
  {
    title: '站点',
    key: 'name',
    minWidth: 180,
    render: (row) =>
      h('div', null, [h('div', { class: 'site-name' }, row.name), row.remark ? h('div', { class: 'ws-muted site-sub' }, row.remark) : null]),
  },
  {
    title: '域名',
    key: 'domains',
    minWidth: 220,
    render: (row) => h('div', { class: 'site-domains' }, (row.domains || []).join('、')),
  },
  { title: '类型', key: 'type', width: 100, render: (row) => (row.type === 'proxy' ? '反向代理' : '静态网站') },
  {
    title: '目录 / 目标',
    key: 'root',
    minWidth: 220,
    render: (row) => h('span', { class: 'ws-mono' }, row.type === 'proxy' ? row.proxy_target : row.root),
  },
  {
    title: '状态',
    key: 'state',
    width: 150,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NTag, { size: 'small', bordered: false, type: row.enabled ? 'success' : 'default' }, { default: () => (row.enabled ? '已启用' : '已停用') }),
          row.ssl ? h(NTag, { size: 'small', bordered: false, type: 'info' }, { default: () => 'HTTPS' }) : null,
          row.custom_config ? h(NTag, { size: 'small', bordered: false, type: 'warning' }, { default: () => '自定义配置' }) : null,
        ],
      }),
  },
  {
    title: '操作',
    key: 'actions',
    width: 290,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NButton, { size: 'tiny', secondary: true, onClick: () => openDetail(row) }, { icon: () => h(Settings2, { size: 13 }), default: () => '设置' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => act(row, row.enabled ? 'disable' : 'enable') }, {
            icon: () => h(Power, { size: 13 }),
            default: () => (row.enabled ? '停用' : '启用'),
          }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => act(row, 'reload') }, { icon: () => h(RotateCw, { size: 13 }), default: () => '重载' }),
          h(
            NPopconfirm,
            { onPositiveClick: () => act(row, 'delete') },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
              default: () => `删除站点 ${row.name}：配置文件与站点证书会被移除，网站目录保留。确认删除？`,
            },
          ),
        ],
      }),
  },
])

const statusRows = computed(() => {
  const st = detail.stats?.status || {}
  return Object.entries(st).map(([k, v]) => ({ key: k, count: v as number }))
})

onMounted(async () => {
  await loadWeb()
  await sites.run()
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">全部网站</h1>
        <div class="ws-muted head-sub">站点配置由面板生成并写入 Nginx / OpenResty；修改后自动测试配置并重载。</div>
      </div>
      <n-space>
        <n-button secondary @click="sites.run()">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button type="primary" :disabled="!web?.installed" @click="openCreate">
          <template #icon><Plus :size="15" /></template>
          新建站点
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="web && !web.installed" type="warning" :show-icon="true" style="margin-bottom: 12px">
      尚未安装 Web 服务器。请先到「软件商店」安装 Nginx 或 OpenResty，再创建站点。
    </n-alert>
    <n-alert v-if="sites.error.value" type="error" :show-icon="true" style="margin-bottom: 12px">{{ sites.error.value }}</n-alert>
    <n-alert v-if="dnsWarnings.length" type="warning" title="站点已创建，以下 DNS 解析需要处理" closable
      style="margin-bottom: 12px" @close="dnsWarnings = []">
      <div v-for="(warning, index) in dnsWarnings" :key="index">{{ warning }}</div>
    </n-alert>

    <n-card :bordered="true" content-style="padding: 0">
      <n-data-table
        :columns="columns"
        :data="sites.data.value || []"
        :loading="sites.loading.value"
        :row-key="(r: Site) => r.id"
        size="small"
        style="min-height: 220px"
      />
    </n-card>

    <!-- 新建站点 -->
    <n-modal v-model:show="creator.show" preset="card" title="新建站点" style="width: min(560px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="类型">
          <n-select
            v-model:value="creator.type"
            :options="[
              { label: '静态网站', value: 'static' },
              { label: '反向代理', value: 'proxy' },
            ]"
          />
        </n-form-item>
        <n-form-item label="域名（每行一个，可带端口，如 example.com:8080）">
          <n-input v-model:value="creator.domains" type="textarea" :rows="4" placeholder="example.com&#10;www.example.com" />
        </n-form-item>
        <n-form-item label="站点名称（可选）">
          <n-input v-model:value="creator.name" placeholder="留空则根据第一个域名生成" />
        </n-form-item>
        <n-form-item v-if="creator.type === 'static'" label="网站目录">
          <n-input v-model:value="creator.root" placeholder="留空使用默认目录 /www/wwwroot/<站点名>" />
        </n-form-item>
        <n-form-item v-else label="代理目标">
          <n-input v-model:value="creator.proxyTarget" placeholder="例如 http://127.0.0.1:3000 或 http://unix:/run/app.sock" />
        </n-form-item>
        <n-form-item label="备注（可选）">
          <n-input v-model:value="creator.remark" />
        </n-form-item>
        <n-form-item label="同时创建 DNS 解析">
          <n-space align="center">
            <n-switch v-model:value="creator.createDns" aria-label="同时创建 DNS 解析" />
            <span class="ws-muted">仅适用于已同步的托管域名，不覆盖已有记录</span>
          </n-space>
        </n-form-item>
        <n-form-item v-if="creator.createDns" label="解析目标" :feedback="creator.dnsError"
          :validation-status="creator.dnsError ? 'error' : undefined">
          <n-space vertical style="width: 100%">
            <n-radio-group v-model:value="creator.dnsSource" size="small">
              <n-radio-button value="public4">本机 IPv4</n-radio-button>
              <n-radio-button value="public6">本机 IPv6</n-radio-button>
              <n-radio-button value="manual">手动填写</n-radio-button>
            </n-radio-group>
            <n-input v-if="creator.dnsSource === 'manual'" v-model:value="creator.dnsIp" placeholder="输入 IPv4 或 IPv6 地址" />
            <template v-else>
              <div style="display: flex; gap: 8px">
                <n-input :value="creator.dnsIp" readonly :placeholder="creator.dnsLoading ? '正在探测本机公网 IP…' : '未获取到地址'" />
                <n-button :loading="creator.dnsLoading" @click="detectDnsIp">重新探测</n-button>
              </div>
              <div class="ws-muted">通过 IPCheck Lite 获取公网出口地址，创建 {{ creator.dnsSource === 'public4' ? 'A' : 'AAAA' }} 记录。请确认该地址可从公网访问。</div>
            </template>
          </n-space>
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="creator.show = false">取消</n-button>
          <n-button type="primary" :disabled="!dnsReady" :loading="creator.saving" @click="submitCreate">创建</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 站点详情 -->
    <n-drawer v-model:show="detail.show" placement="right" :width="860">
      <n-drawer-content :title="`站点设置 · ${detail.site?.name || ''}`" :native-scrollbar="false">
        <n-tabs v-model:value="detail.tab" type="line" animated @update:value="loadTab">
          <n-tab-pane name="basic" tab="基本设置">
            <n-form label-placement="top">
              <n-form-item label="域名（每行一个）">
                <n-input v-model:value="detail.form.domains" type="textarea" :rows="4" />
              </n-form-item>
              <n-form-item v-if="detail.site?.type === 'static'" label="网站目录">
                <n-input v-model:value="detail.form.root" />
              </n-form-item>
              <n-form-item v-else label="代理目标">
                <n-input v-model:value="detail.form.proxyTarget" />
              </n-form-item>
              <n-form-item label="备注">
                <n-input v-model:value="detail.form.remark" />
              </n-form-item>
              <n-form-item label="强制 HTTPS 跳转">
                <n-switch v-model:value="detail.form.forceHttps" />
              </n-form-item>
              <n-form-item label="WAF 防护">
                <n-switch v-model:value="detail.form.waf" />
              </n-form-item>
            </n-form>
            <n-button type="primary" @click="saveBasic">保存设置</n-button>
            <div class="ws-muted meta-line">
              访问日志：{{ detail.site?.access_log }} · 错误日志：{{ detail.site?.error_log }} · 创建于
              {{ detail.site?.created ? formatTime(detail.site.created) : '-' }}
            </div>
          </n-tab-pane>

          <n-tab-pane name="config" tab="配置文件">
            <n-alert v-if="detail.config.custom" type="warning" :show-icon="true" style="margin-bottom: 8px">
              当前使用自定义配置，面板不再自动改写该文件；「恢复自动生成」会丢弃自定义内容。
            </n-alert>
            <div class="ws-muted meta-line">{{ detail.config.path }}</div>
            <CodeEditor
              v-model="detail.config.content"
              language="ini"
              :dark="theme.isDark"
              height="460px"
              @save="saveConfig"
            />
            <n-space style="margin-top: 10px">
              <n-button type="primary" @click="saveConfig">保存并重载</n-button>
              <n-button secondary @click="resetConfig">恢复自动生成</n-button>
            </n-space>

            <div class="section-title">配置历史</div>
            <div v-if="detail.configHistory.length" class="history-list">
              <div v-for="h in detail.configHistory" :key="`${h.ts}-${h.note}`" class="history-row">
                <div>
                  <span class="ws-mono">{{ formatTime(h.ts) }}</span>
                  <n-tag size="small" :bordered="false" style="margin-left: 8px">{{ h.note }}</n-tag>
                  <span class="ws-muted" style="margin-left: 8px">{{ h.size }} 字节</span>
                </div>
                <n-space>
                  <n-button size="small" secondary @click="viewRevision(h.ts)">查看</n-button>
                  <n-popconfirm @positive-click="restoreRevision(h.ts)">
                    <template #trigger><n-button size="small" quaternary>恢复</n-button></template>
                    用该版本覆盖当前站点配置？会先执行语法检查，失败时自动还原。
                  </n-popconfirm>
                </n-space>
              </div>
            </div>
            <div v-else class="ws-muted meta-line">暂无历史版本，保存配置后自动生成。</div>
            <div v-if="detail.revision.show" style="margin-top: 10px">
              <div class="ws-muted meta-line">历史版本 {{ formatTime(detail.revision.ts) }}</div>
              <pre class="log-box">{{ detail.revision.content }}</pre>
            </div>
          </n-tab-pane>

          <n-tab-pane name="logs" tab="日志">
            <n-space style="margin-bottom: 8px">
              <n-button size="small" secondary @click="loadTab('logs')">刷新</n-button>
              <n-popconfirm @positive-click="clearLogs">
                <template #trigger><n-button size="small" quaternary>清空日志</n-button></template>
                清空该站点的访问日志与错误日志？
              </n-popconfirm>
            </n-space>
            <h4 class="log-title">访问日志</h4>
            <pre class="log-box">{{ detail.logs.access.join('\n') || '暂无日志' }}</pre>
            <h4 class="log-title">错误日志</h4>
            <pre class="log-box">{{ detail.logs.error.join('\n') || '暂无日志' }}</pre>
          </n-tab-pane>

          <n-tab-pane name="stats" tab="统计">
            <div v-if="detail.stats" class="stats-grid">
              <div class="stat-box"><div class="ws-muted">总请求</div><div class="stat-num">{{ detail.stats.total }}</div></div>
              <div class="stat-box"><div class="ws-muted">流量</div><div class="stat-num">{{ (detail.stats.bytes / 1024 / 1024).toFixed(2) }} MB</div></div>
              <div v-for="s in statusRows" :key="s.key" class="stat-box">
                <div class="ws-muted">{{ s.key }}</div>
                <div class="stat-num">{{ s.count }}</div>
              </div>
            </div>
            <div v-if="detail.stats" class="top-lists">
              <div>
                <h4 class="log-title">访问 IP Top 10</h4>
                <div v-for="i in detail.stats.top_ips" :key="i.key" class="top-row">
                  <span class="ws-mono">{{ i.key }}</span><span>{{ i.count }}</span>
                </div>
              </div>
              <div>
                <h4 class="log-title">路径 Top 10</h4>
                <div v-for="p in detail.stats.top_paths" :key="p.key" class="top-row">
                  <span class="ws-mono">{{ p.key }}</span><span>{{ p.count }}</span>
                </div>
              </div>
            </div>
          </n-tab-pane>

          <n-tab-pane name="ssl" tab="SSL">
            <n-alert v-if="detail.ssl && !detail.ssl.ssl" type="info" :show-icon="true" style="margin-bottom: 10px">
              当前站点未启用 HTTPS。可在证书中心签发证书后部署到本站点。
            </n-alert>
            <div v-if="detail.ssl?.cert && detail.ssl.cert.subject" class="cert-box">
              <div>主题：{{ detail.ssl.cert.subject }}</div>
              <div>颁发者：{{ detail.ssl.cert.issuer }}</div>
              <div>有效期：{{ detail.ssl.cert.not_before }} → {{ detail.ssl.cert.not_after }}（剩余 {{ detail.ssl.cert.days_left }} 天）</div>
              <div>模式：{{ detail.ssl.ssl_mode }}</div>
            </div>
            <n-form label-placement="top" style="margin-top: 12px">
              <n-form-item label="从证书中心部署（仅列出已签发证书，且必须覆盖站点全部域名）">
                <n-select
                  v-model:value="detail.deployCertId"
                  :options="detail.certs.map((c) => ({ label: `${c.domain}（${c.covers}）`, value: c.id }))"
                  placeholder="选择证书"
                />
              </n-form-item>
            </n-form>
            <n-space>
              <n-button type="primary" :disabled="!detail.deployCertId" @click="deployCert">部署证书</n-button>
              <n-popconfirm @positive-click="turnOffSsl">
                <template #trigger><n-button secondary :disabled="!detail.ssl?.ssl">关闭 HTTPS</n-button></template>
                关闭后站点将只监听 HTTP，确认继续？
              </n-popconfirm>
            </n-space>
          </n-tab-pane>
        </n-tabs>
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.site-name {
  font-weight: 500;
}
.site-sub {
  font-size: 12px;
}
.site-domains {
  word-break: break-all;
}
.meta-line {
  font-size: 12px;
  margin: 8px 0;
}
.log-title {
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
  max-height: 260px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(110px, 1fr));
  gap: 10px;
}
.stat-box {
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  padding: 10px 12px;
}
.stat-num {
  font-size: 18px;
  font-weight: 600;
  margin-top: 4px;
}
.top-lists {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 16px;
  margin-top: 8px;
}
.top-row {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  font-size: 12px;
  padding: 3px 0;
  border-bottom: 1px dashed var(--ws-border);
}
.cert-box {
  font-size: 13px;
  line-height: 1.8;
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  padding: 10px 12px;
}
.section-title {
  font-weight: 600;
  font-size: 13px;
  margin: 16px 0 8px;
}
.history-list {
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  overflow: hidden;
}
.history-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 10px;
  border-bottom: 1px solid var(--ws-border);
}
.history-row:last-child {
  border-bottom: none;
}
</style>

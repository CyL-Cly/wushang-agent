<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NForm,
  NFormItem,
  NIcon,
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
import { RefreshCw, Plus, Settings2, Trash2, Power, RotateCw, FlaskConical, CircleCheck, CircleX, ShieldCheck, ExternalLink, FolderOpen, Search } from 'lucide-vue-next'
import { useRouter } from 'vue-router'
import { certApi, dnsApi, siteApi, webserverApi, type Certificate, type ConfigRevision, type DnsZone, type Site, type SiteSelftestResult } from '../../api/modules'
import { errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'
import { useThemeStore } from '../../stores/theme'
import { useAuthStore } from '../../stores/auth'
import CodeEditor from '../../components/CodeEditor.vue'

const message = useMessage()
const theme = useThemeStore()
const auth = useAuthStore()
const router = useRouter()

const web = ref<Record<string, any> | null>(null)
const sites = useAsync(() => siteApi.list())
const statusFilter = ref<'all' | 'enabled' | 'disabled' | 'ssl' | 'static' | 'proxy' | 'php' | 'baota'>('all')
const keyword = ref('')
const isNarrow = ref(typeof window !== 'undefined' ? window.innerWidth < 760 : false)

function onResize() {
  isNarrow.value = window.innerWidth < 760
}

function onGlobalRefresh() {
  void loadWeb()
  void sites.run()
}

const siteCounts = computed(() => {
  const list = sites.data.value || []
  return {
    all: list.length,
    enabled: list.filter((s) => s.enabled).length,
    disabled: list.filter((s) => !s.enabled).length,
    ssl: list.filter((s) => s.ssl).length,
    static: list.filter((s) => s.type === 'static').length,
    proxy: list.filter((s) => s.type === 'proxy').length,
    php: list.filter((s) => s.type === 'php').length,
    baota: list.filter((s) => s.source === 'baota').length,
  }
})

const filteredSites = computed(() => {
  const list = sites.data.value || []
  const kw = keyword.value.trim().toLowerCase()
  return list.filter((s) => {
    if (statusFilter.value === 'enabled' && !s.enabled) return false
    if (statusFilter.value === 'disabled' && s.enabled) return false
    if (statusFilter.value === 'ssl' && !s.ssl) return false
    if (['static', 'proxy', 'php'].includes(statusFilter.value) && s.type !== statusFilter.value) return false
    if (statusFilter.value === 'baota' && s.source !== 'baota') return false
    if (!kw) return true
    const hay = `${s.name || ''} ${(s.domains || []).join(' ')} ${s.root || ''} ${s.proxy_target || ''} ${s.remark || ''}`.toLowerCase()
    return hay.includes(kw)
  })
})

function siteUrl(site: Site | null): string {
  const d = site?.domains?.[0]
  if (!d) return ''
  return `${site?.ssl ? 'https' : 'http'}://${d}`
}

function openRootDir(site: Site | null) {
  if (!site?.root) return
  void router.push({ path: '/files', query: { path: site.root } })
}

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

// ------------------------- 实测建站 -------------------------

const selftest = reactive({
  show: false,
  running: false,
  zones: [] as DnsZone[],
  zoneId: null as number | null,
  prefix: '',
  ip: '',
  ipLoading: false,
  ipError: '',
  verifyPublic: true,
  keep: false,
  result: null as SiteSelftestResult | null,
  error: '',
})

const selftestDomain = computed(() => {
  const zone = selftest.zones.find((z) => z.id === selftest.zoneId)
  const prefix = selftest.prefix.trim().toLowerCase()
  if (!zone || !prefix) return ''
  return `${prefix}.${zone.domain}`
})

function randomPrefix() {
  return 'wstest-' + Math.random().toString(16).slice(2, 8).padEnd(6, '0')
}

async function detectSelftestIp() {
  selftest.ipLoading = true
  selftest.ipError = ''
  try {
    const { ip } = await siteApi.dnsIp('public4')
    selftest.ip = ip
  } catch (e) {
    selftest.ipError = errorMessage(e)
  } finally {
    selftest.ipLoading = false
  }
}

async function openSelftest() {
  selftest.show = true
  selftest.running = false
  selftest.result = null
  selftest.error = ''
  selftest.keep = false
  selftest.verifyPublic = true
  selftest.prefix = randomPrefix()
  selftest.ip = ''
  selftest.ipError = ''
  try {
    selftest.zones = (await dnsApi.zones()).filter((z) => z.authoritative && !z.lost)
  } catch (e) {
    selftest.zones = []
    selftest.error = '加载托管域名失败：' + errorMessage(e)
  }
  selftest.zoneId = selftest.zones.length ? selftest.zones[0].id : null
  await detectSelftestIp()
}

async function runSelftest() {
  if (selftest.running) return
  if (!selftest.zoneId) {
    message.warning('请选择托管域名')
    return
  }
  if (!selftest.prefix.trim()) {
    message.warning('请填写子域名前缀')
    return
  }
  selftest.running = true
  selftest.result = null
  selftest.error = ''
  try {
    const r = await siteApi.selftest({
      zone_id: selftest.zoneId,
      prefix: selftest.prefix.trim(),
      ip: selftest.ip.trim(),
      verify_public: selftest.verifyPublic,
      keep: selftest.keep,
    })
    selftest.result = r
    if (r.ok) message.success(r.kept ? '建站实测通过，站点已保留' : '建站实测通过，测试资源已清理')
    else message.warning('建站实测未通过，请查看步骤详情')
    await sites.run()
  } catch (e) {
    selftest.error = errorMessage(e)
    message.error('实测建站失败：' + selftest.error)
  } finally {
    selftest.running = false
  }
}

async function openDetail(row: Site, initialTab = 'basic') {
  detail.show = true
  detail.tab = initialTab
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
  await loadTab(initialTab)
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
    detail.site.custom_config = true
    message.success('自定义配置已保存并重载')
    await sites.run()
    await loadTab('config')
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  }
}

async function resetConfig() {
  if (!detail.site) return
  try {
    await siteApi.saveConfig(detail.site.id, { reset: true })
    detail.site.custom_config = false
    message.success('已恢复为面板自动生成的配置')
    await sites.run()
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

// 跳到证书中心并预填本站点域名（匹配到对应的托管域名与 DNS 账号）。
function goIssueCert() {
  const host = (detail.site?.domains?.[0] || '').replace(/:\d+$/, '')
  if (!host) {
    message.warning('站点还没有配置域名')
    return
  }
  detail.show = false
  void router.push({ path: '/ssl/certificates', query: { issue: host } })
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

type Transfer = { site: Site; state: '等待' | '接管中' | '成功' | '失败'; detail: string }
const takeover = reactive({
  show: false, running: false, done: false, all: false, rows: [] as Transfer[],
})
const transferred = computed(() => takeover.rows.filter(r => r.state === '成功').length)

function confirmTakeover(row?: Site) {
  const targets = row ? [row] : (sites.data.value || []).filter(s => s.source === 'baota')
  takeover.rows = targets.map(site => ({ site, state: '等待', detail: '' }))
  takeover.all = !row
  takeover.done = false
  takeover.show = true
}

async function runTakeover() {
  if (takeover.running || takeover.done) return
  takeover.running = true
  try {
    for (const item of takeover.rows) {
      item.state = '接管中'
      try {
        const result = await siteApi.takeover(item.site)
        item.state = '成功'
        item.detail = '备份位置 ' + result.backup
      } catch (e) {
        item.state = '失败'
        item.detail = errorMessage(e)
      }
    }
    if (transferred.value && statusFilter.value === 'baota') statusFilter.value = 'all'
    await sites.run()
  } finally {
    takeover.running = false
    takeover.done = true
  }
}

const columns = computed<DataTableColumns<Site>>(() => [
  {
    title: '站点',
    key: 'name',
    minWidth: 180,
    render: (row) =>
      h('div', null, [
        h('div', { class: 'site-name' }, row.name),
        row.source === 'baota' ? h(NTag, { size: 'small', bordered: false }, { default: () => '宝塔' }) : null,
        row.remark ? h('div', { class: 'ws-muted site-sub' }, row.remark) : null,
      ]),
  },
  {
    title: '域名',
    key: 'domains',
    minWidth: 220,
    render: (row) => {
      const url = siteUrl(row)
      return h('div', { class: 'site-domains-cell' }, [
        h('span', { class: 'site-domains' }, (row.domains || []).join('、')),
        url
          ? h(
              'a',
              {
                href: url,
                target: '_blank',
                rel: 'noreferrer',
                class: 'site-ext-link',
                title: '在新窗口访问 ' + url,
                onClick: (e: MouseEvent) => e.stopPropagation(),
              },
              [h(ExternalLink, { size: 12 })],
            )
          : null,
      ])
    },
  },
  { title: '类型', key: 'type', width: 96, render: (row) => row.type === 'proxy' ? '反向代理' : row.type === 'php' ? 'PHP' : '静态网站' },
  {
    title: '目录 / 目标',
    key: 'root',
    minWidth: 220,
    render: (row) =>
      row.type === 'proxy'
        ? h('span', { class: 'ws-mono' }, row.proxy_target || '—')
        : h(
            'button',
            {
              class: 'root-link ws-mono',
              title: '在文件管理中打开 ' + row.root,
              onClick: () => openRootDir(row),
            },
            [h(FolderOpen, { size: 13 }), h('span', row.root)],
          ),
  },
  {
    title: '状态',
    key: 'state',
    width: 210,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NTag, { size: 'small', bordered: false, type: row.enabled ? 'success' : 'default' }, { default: () => (row.enabled ? '运行中' : '已停用') }),
          h(
            NTag,
            {
              size: 'small',
              bordered: false,
              type: row.ssl ? 'info' : 'warning',
              ...(row.source === 'baota' ? {} : {
                class: 'clickable-tag',
                title: row.ssl ? '点击查看或管理 SSL 证书' : '点击部署或申请 SSL 证书',
                onClick: () => openDetail(row, 'ssl'),
              }),
            },
            { default: () => row.source === 'baota' && !row.config_exists ? 'HTTPS 未知' : row.ssl ? 'HTTPS' : '未部署 SSL' },
          ),
          row.waf ? h(NTag, { size: 'small', bordered: false, type: 'success' }, { default: () => 'WAF' }) : null,
          row.custom_config ? h(NTag, { size: 'small', bordered: false, type: 'warning' }, { default: () => '自定义' }) : null,
        ],
      }),
  },
  {
    title: '操作',
    key: 'actions',
    width: 290,
    render: (row) =>
      row.source === 'baota' ? h(NButton, {
        type: 'primary', size: 'small', secondary: true, disabled: !auth.isAdmin || takeover.running,
        onClick: () => confirmTakeover(row),
      }, { default: () => '接管' }) :
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NButton, { size: 'tiny', secondary: true, onClick: () => openDetail(row, row.custom_config ? 'config' : 'basic') }, { icon: () => h(Settings2, { size: 13 }), default: () => '设置' }),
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
  window.addEventListener('resize', onResize)
  window.addEventListener('ws:refresh', onGlobalRefresh)
  await loadWeb()
  await sites.run()
})

onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  window.removeEventListener('ws:refresh', onGlobalRefresh)
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">全部网站</h1>
        <div class="ws-muted head-sub">面板生成站点配置，自动测试并重载<router-link class="ws-link" to="/sites/webserver">Web 服务器</router-link>。可统一管理<router-link class="ws-link" to="/ssl/certificates">SSL 证书</router-link>和<router-link class="ws-link" to="/waf">WAF 规则</router-link>。</div>
      </div>
      <n-space>
        <n-button secondary @click="sites.run()">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button v-if="siteCounts.baota" type="primary" secondary :disabled="!auth.isAdmin || takeover.running" @click="confirmTakeover()">
          接管全部
        </n-button>
        <n-button secondary :disabled="!web?.installed" @click="openSelftest">
          <template #icon><FlaskConical :size="15" /></template>
          实测建站
        </n-button>
        <n-button type="primary" :disabled="!web?.installed" @click="openCreate">
          <template #icon><Plus :size="15" /></template>
          新建站点
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="web && !web.installed" type="warning" :show-icon="true" style="margin-bottom: 12px">
      创建站点前需要安装 Web 服务器。<router-link class="ws-link" to="/software?app=nginx">去安装 Nginx</router-link> 或 <router-link class="ws-link" to="/software?app=openresty">去安装 OpenResty</router-link>
    </n-alert>
    <n-alert v-if="sites.error.value" type="error" :show-icon="true" style="margin-bottom: 12px">{{ sites.error.value }}</n-alert>
    <n-alert v-if="dnsWarnings.length" type="warning" title="站点已创建，以下 DNS 解析需要处理" closable
      style="margin-bottom: 12px" @close="dnsWarnings = []">
      <div v-for="(warning, index) in dnsWarnings" :key="index">{{ warning }}</div>
      <router-link class="ws-link" to="/domains/records">检查 DNS 解析</router-link>
    </n-alert>

    <n-card :bordered="true" content-style="padding: 12px">
      <div class="ws-filter-bar">
        <div class="filter-pills">
          <button class="pill-btn" :class="{ active: statusFilter === 'all' }" @click="statusFilter = 'all'">全部 ({{ siteCounts.all }})</button>
          <button class="pill-btn" :class="{ active: statusFilter === 'enabled' }" @click="statusFilter = 'enabled'">运行中 ({{ siteCounts.enabled }})</button>
          <button class="pill-btn" :class="{ active: statusFilter === 'disabled' }" @click="statusFilter = 'disabled'">已停用 ({{ siteCounts.disabled }})</button>
          <button class="pill-btn" :class="{ active: statusFilter === 'ssl' }" @click="statusFilter = 'ssl'">已开 HTTPS ({{ siteCounts.ssl }})</button>
          <button class="pill-btn" :class="{ active: statusFilter === 'static' }" @click="statusFilter = 'static'">静态 ({{ siteCounts.static }})</button>
          <button class="pill-btn" :class="{ active: statusFilter === 'proxy' }" @click="statusFilter = 'proxy'">反代 ({{ siteCounts.proxy }})</button>
          <button v-if="siteCounts.php || statusFilter === 'php'" class="pill-btn" :class="{ active: statusFilter === 'php' }" @click="statusFilter = 'php'">PHP ({{ siteCounts.php }})</button>
          <button v-if="siteCounts.baota || statusFilter === 'baota'" class="pill-btn" :class="{ active: statusFilter === 'baota' }" @click="statusFilter = 'baota'">宝塔 ({{ siteCounts.baota }})</button>
        </div>
        <n-input v-model:value="keyword" size="small" clearable placeholder="搜索站点名、域名、目录或备注" style="width: 240px">
          <template #prefix><n-icon :component="Search" :size="14" /></template>
        </n-input>
      </div>
      <n-data-table
        :columns="columns"
        :data="filteredSites"
        :loading="sites.loading.value"
        :row-key="(r: Site) => r.id"
        size="small"
        style="min-height: 220px"
      />
    </n-card>

    <n-modal v-model:show="takeover.show" preset="card" style="width: min(620px, 94vw)"
      :title="takeover.all ? '接管全部宝塔站点' : '接管宝塔站点'"
      :mask-closable="!takeover.running" :close-on-esc="!takeover.running" :closable="!takeover.running">
      <n-alert v-if="!takeover.done" type="warning" :show-icon="true">
        <div v-if="takeover.all">将逐个接管全部 {{ takeover.rows.length }} 个宝塔站点，包括当前筛选之外的站点。请保持页面打开。</div>
        接管前会备份配置和记录。成功后将从宝塔移除该站点和域名绑定，改由本面板管理，并重载 Web 服务器。
        网站文件留在原目录，原配置按自定义配置保留。现有证书会复制过来，请在证书中心另行配置续签。
      </n-alert>
      <n-alert v-else :type="transferred === takeover.rows.length ? 'success' : 'warning'">
        接管完成，成功 {{ transferred }} 个，失败 {{ takeover.rows.length - transferred }} 个。
      </n-alert>
      <div class="transfer-list" aria-live="polite">
        <div v-for="item in takeover.rows" :key="item.site.id" class="transfer-row">
          <n-tag size="small" :type="item.state === '成功' ? 'success' : item.state === '失败' ? 'error' : 'default'">{{ item.state }}</n-tag>
          <div>
            <strong>{{ item.site.name }}</strong>
            <div class="ws-muted">{{ item.detail || item.site.domains.join('、') }}</div>
          </div>
        </div>
      </div>
      <template #footer>
        <n-space justify="end">
          <n-button v-if="!takeover.running" @click="takeover.show = false">{{ takeover.done ? '关闭' : '取消' }}</n-button>
          <n-button v-if="!takeover.done" type="primary" :loading="takeover.running" @click="runTakeover">
            {{ takeover.all ? '确认接管全部' : '确认接管' }}
          </n-button>
        </n-space>
      </template>
    </n-modal>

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
            <span class="ws-muted">仅适用于已同步的<router-link class="ws-link" to="/domains/zones" target="_blank" rel="noopener">托管域名</router-link>，不覆盖已有记录</span>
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

    <!-- 实测建站 -->
    <n-modal v-model:show="selftest.show" preset="card" title="实测建站" style="width: min(620px, 94vw)">
      <n-alert type="info" :show-icon="false" style="margin-bottom: 12px">
        真实创建 DNS 解析与静态站点，验证本机与公网访问后自动清理（可选择保留），用于确认 Web 服务器、DNS 账号与站点链路正常。
      </n-alert>
      <n-form label-placement="top">
        <n-form-item label="托管域名">
          <n-select
            v-model:value="selftest.zoneId"
            :options="selftest.zones.map((z) => ({ label: `${z.domain}（${z.provider} · ${z.account_name || '默认账号'}）`, value: z.id }))"
            :disabled="!selftest.zones.length || selftest.running"
            placeholder="请先在域名管理中同步托管域名"
          />
        </n-form-item>
        <n-form-item label="子域名前缀">
          <n-input
            v-model:value="selftest.prefix"
            :disabled="selftest.running"
            :input-props="{ 'aria-label': '子域名前缀' }"
            placeholder="例如 wstest-abc123"
          />
        </n-form-item>
        <n-form-item label="测试域名">
          <n-input
            :value="selftestDomain || '选择托管域名并填写前缀后自动生成'"
            :input-props="{ 'aria-label': '测试域名' }"
            readonly
          />
        </n-form-item>
        <n-form-item label="解析目标 IP" :feedback="selftest.ipError" :validation-status="selftest.ipError ? 'error' : undefined">
          <div style="display: flex; gap: 8px; width: 100%">
            <n-input
              v-model:value="selftest.ip"
              :disabled="selftest.running"
              :input-props="{ 'aria-label': '解析目标 IP' }"
              :placeholder="selftest.ipLoading ? '正在探测本机公网 IP…' : '留空则自动探测本机公网 IPv4'"
            />
            <n-button :loading="selftest.ipLoading" :disabled="selftest.running" @click="detectSelftestIp">探测本机 IP</n-button>
          </div>
        </n-form-item>
        <n-form-item label="公网校验">
          <n-switch v-model:value="selftest.verifyPublic" :disabled="selftest.running" aria-label="公网校验" />
          <span class="ws-muted" style="margin-left: 10px">等待公共 DNS 生效并验证公网 HTTP 访问（最多约 20 秒）</span>
        </n-form-item>
        <n-form-item label="保留测试资源">
          <n-switch v-model:value="selftest.keep" :disabled="selftest.running" aria-label="保留测试资源" />
          <span class="ws-muted" style="margin-left: 10px">关闭时实测结束会自动删除测试站点与 DNS 记录</span>
        </n-form-item>
      </n-form>
      <n-alert v-if="selftest.result" :type="selftest.result.ok ? 'success' : 'warning'" :show-icon="true" style="margin-bottom: 12px">
        <div>
          实测{{ selftest.result.ok ? '通过' : '未通过' }} · {{ selftest.result.domain || '—' }} → {{ selftest.result.ip || '—' }}（{{ selftest.result.record_type || 'A' }}），耗时
          {{ (selftest.result.duration_ms / 1000).toFixed(1) }} 秒
        </div>
        <div v-if="selftest.result.kept && selftest.result.url" style="margin-top: 4px">
          站点已保留：<a :href="selftest.result.url" target="_blank" rel="noreferrer">{{ selftest.result.url }}</a>（站点 {{ selftest.result.site_name }}）
        </div>
      </n-alert>
      <div v-if="selftest.result" class="selftest-steps">
        <div v-for="step in selftest.result.steps" :key="step.id" class="selftest-step">
          <CircleCheck v-if="step.ok" :size="16" style="color: #18a058; flex: none; margin-top: 2px" />
          <CircleX v-else :size="16" style="color: #d03050; flex: none; margin-top: 2px" />
          <div class="selftest-step-body">
            <div class="selftest-step-title">
              {{ step.title }}<span class="ws-muted" style="margin-left: 8px; font-weight: 400">{{ step.duration_ms }} ms</span>
            </div>
            <div class="ws-muted selftest-step-detail">{{ step.detail }}</div>
          </div>
        </div>
      </div>
      <n-alert v-if="!selftest.zones.length && !selftest.error" type="warning" :show-icon="true" style="margin-top: 12px">
        还没有已同步的托管域名。请先<router-link class="ws-link" to="/domains/accounts">添加 DNS 账号</router-link>，等待域名同步后再实测。
      </n-alert>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary :disabled="selftest.running" @click="selftest.show = false">关闭</n-button>
          <n-button
            type="primary"
            :loading="selftest.running"
            :disabled="!web?.installed || !selftest.zones.length || !selftest.prefix.trim()"
            @click="runSelftest"
          >
            <template #icon><FlaskConical :size="15" /></template>
            {{ selftest.running ? '正在实测…' : '开始实测' }}
          </n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 站点详情 -->
    <n-drawer v-model:show="detail.show" placement="right" :width="900">
      <n-drawer-content :native-scrollbar="false">
        <template #header>
          <div class="drawer-head-row">
            <span>站点设置 · {{ detail.site?.name || '' }}</span>
            <n-space :size="6">
              <n-button v-if="detail.site?.type !== 'proxy' && detail.site?.root" size="tiny" secondary @click="openRootDir(detail.site)">
                <template #icon><FolderOpen :size="13" /></template>
                打开目录
              </n-button>
              <n-button v-if="siteUrl(detail.site)" size="tiny" secondary tag="a" :href="siteUrl(detail.site)" target="_blank" rel="noreferrer">
                <template #icon><ExternalLink :size="13" /></template>
                访问站点
              </n-button>
            </n-space>
          </div>
        </template>
        <n-tabs v-model:value="detail.tab" type="line" :placement="isNarrow ? 'top' : 'left'" animated @update:value="loadTab">
          <n-tab-pane name="basic" tab="基本设置">
            <n-alert v-if="detail.site?.custom_config" type="info">当前使用自定义配置，请在「配置文件」中修改站点规则。</n-alert>
            <n-form v-else label-placement="top">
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
                <router-link class="ws-link" style="margin-left: 10px" to="/waf" target="_blank" rel="noopener">配置 WAF 规则</router-link>
              </n-form-item>
            </n-form>
            <n-button v-if="!detail.site?.custom_config" type="primary" @click="saveBasic">保存设置</n-button>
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
              <n-popconfirm v-if="detail.config.custom" @positive-click="resetConfig">
                <template #trigger><n-button secondary>恢复自动生成</n-button></template>
                确认用面板模板替换当前配置？自定义代理、登录验证及重写规则可能丢失。
              </n-popconfirm>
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
              当前站点未启用 HTTPS。可点击「申请证书」前往证书中心签发（自动匹配托管域名与 DNS 账号，签发后自动部署），或从已有证书部署到本站点。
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
              <n-button secondary @click="goIssueCert">
                <template #icon><ShieldCheck :size="15" /></template>
                申请证书
              </n-button>
              <n-popconfirm v-if="!detail.site?.custom_config" @positive-click="turnOffSsl">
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
.transfer-list {
  max-height: 44vh;
  overflow: auto;
}
.transfer-row {
  display: flex;
  gap: 12px;
  padding: 10px 0;
  border-bottom: 1px solid var(--ws-border);
  overflow-wrap: anywhere;
}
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
.site-domains-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.site-domains {
  word-break: break-all;
}
.site-ext-link {
  display: inline-flex;
  align-items: center;
  color: var(--ws-text-2);
  flex: none;
}
.site-ext-link:hover {
  color: var(--ws-primary);
}
.root-link {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  border: none;
  background: transparent;
  padding: 2px 4px;
  border-radius: 4px;
  color: var(--ws-text);
  cursor: pointer;
  text-align: left;
  word-break: break-all;
}
.root-link:hover {
  color: var(--ws-primary);
  background: var(--ws-primary-soft);
}
.clickable-tag {
  cursor: pointer;
}
.filter-pills {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.pill-btn {
  height: 27px;
  padding: 0 11px;
  border-radius: 999px;
  border: 1px solid var(--ws-border);
  background: var(--ws-bg-soft);
  color: var(--ws-text-2);
  font-size: 12px;
  cursor: pointer;
  transition: all 0.12s;
}
.pill-btn:hover {
  border-color: var(--ws-primary);
  color: var(--ws-text);
}
.pill-btn.active {
  border-color: var(--ws-primary);
  background: var(--ws-primary-soft);
  color: var(--ws-primary);
  font-weight: 600;
}
.drawer-head-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  width: 100%;
  flex-wrap: wrap;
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
.selftest-steps {
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  overflow: hidden;
}
.selftest-step {
  display: flex;
  gap: 10px;
  padding: 9px 12px;
  border-bottom: 1px solid var(--ws-border);
}
.selftest-step:last-child {
  border-bottom: none;
}
.selftest-step-title {
  font-size: 13px;
  font-weight: 600;
}
.selftest-step-detail {
  font-size: 12px;
  margin-top: 2px;
  word-break: break-all;
  line-height: 1.5;
}
</style>

<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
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
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  useDialog,
  useMessage,
  type DataTableColumns,
} from 'naive-ui'
import { RefreshCw, Plus, Upload, RotateCw, ServerCog, History, Trash2, Download, KeyRound, ShieldCheck } from 'lucide-vue-next'
import { certApi, dnsApi, siteApi, type Certificate, type DnsAccount, type DnsZone, type Site } from '../../api/modules'
import { apiUrl, errorMessage, formatTime } from '../../api/client'
import { useAsync } from '../../composables/useAsync'
import { useTaskStore } from '../../stores/tasks'
import ExpiryBadge from '../../components/ExpiryBadge.vue'
import CertificateOrders from './CertificateOrders.vue'
import { autoRenewTargets, groupCertOrders, runAutoRenewBatch } from '../../utils/certRenewal'
import {
  certExpiryInfo,
  certPatterns,
  compareCertExpiry,
  domainMatchesPattern,
  isWildcardCert,
  sslModeLabel,
  stripHostPort,
} from '../../utils/certExpiry'

const message = useMessage()
const dialog = useDialog()
const tasks = useTaskStore()
const route = useRoute()
const router = useRouter()

const accounts = ref<DnsAccount[]>([])
const zones = ref<DnsZone[]>([])
const statusFilter = ref<string | null>(null)
const keyword = ref(typeof route.query.domain === 'string' ? route.query.domain : '')
const checked = ref<number[]>([])
const renewal = ref<Awaited<ReturnType<typeof certApi.renewal>> | null>(null)
const ordersByCert = computed(() => groupCertOrders(renewal.value?.acme_orders))
const expiryFilter = ref<'all' | 'ok' | 'warning' | 'critical' | 'expired'>('all')

const siteList = ref<Site[]>([])
const siteSslMap = ref<Record<string, Record<string, any>>>({})
const loadingBindings = ref(false)
const bindingsKeyword = ref('')

const certs = useAsync(() =>
  certApi.list({ status: statusFilter.value || undefined, q: keyword.value.trim() || undefined }),
)

function certBoundDomains(cert: Certificate): string[] {
  const patterns = certPatterns(cert)
  if (!patterns.length || !siteList.value.length) return []
  const hosts = new Set<string>()
  for (const s of siteList.value) {
    if (!s.ssl) continue
    for (const raw of s.domains || []) {
      const host = stripHostPort(raw)
      if (host && patterns.some((p) => domainMatchesPattern(host, p))) hosts.add(host)
    }
  }
  return Array.from(hosts)
}

function boundDomainCountOf(cert: Certificate): number {
  if (siteList.value.length) return certBoundDomains(cert).length
  return Number(cert.deployed_sites ?? 0)
}

const allCerts = computed<Certificate[]>(() => (Array.isArray(certs.data.value) ? certs.data.value : []))

const displayCerts = computed<Certificate[]>(() => {
  const q = keyword.value.trim().toLowerCase()
  return allCerts.value
    .filter((c) => {
      if (expiryFilter.value !== 'all' && certExpiryInfo(c).level !== expiryFilter.value) return false
      if (!q) return true
      const hay = [c.domain, c.covers, c.san, c.account_name, c.provider_name, c.provider, c.ca, c.issuer, c.algorithm]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
      return hay.includes(q)
    })
    .slice()
    .sort(compareCertExpiry)
})

const selectedCerts = computed(() => {
  const ids = new Set(checked.value)
  return displayCerts.value.filter((cert) => ids.has(cert.id))
})
// A filter change must not leave hidden domains in the next batch.
watch(displayCerts, () => {
  if (checked.value.length !== selectedCerts.value.length) checked.value = selectedCerts.value.map((cert) => cert.id)
})

const updatingRenewal = reactive(new Set<number>())
const batchProgress = ref<{ enabled: boolean; done: number; total: number } | null>(null)
const batchFailure = ref<{ summary: string; details: string[] } | null>(null)
const canEnable = computed(() => autoRenewTargets(selectedCerts.value, true).length)
const canDisable = computed(() => autoRenewTargets(selectedCerts.value, false).length)
const manualCount = computed(() => selectedCerts.value.length - canEnable.value - canDisable.value)

const expiryFilterNames: Record<string, string> = {
  all: '全部到期状态',
  ok: '正常（≥30天）',
  warning: '临期（15–30天）',
  critical: '紧急（<15天）',
  expired: '已过期',
}

const certHealth = computed(() => {
  const c = { ok: 0, warning: 0, critical: 0, expired: 0, wildcard: 0 }
  for (const cert of allCerts.value) {
    const lv = certExpiryInfo(cert).level
    if (lv === 'ok' || lv === 'warning' || lv === 'critical' || lv === 'expired') c[lv] += 1
    if (isWildcardCert(cert)) c.wildcard += 1
  }
  return c
})

const healthTiles = computed(() => {
  const total = allCerts.value.length
  const hStats = certHealth.value
  return [
    { key: 'all' as const, label: '全部证书', count: total, sub: `泛域名证书 ${hStats.wildcard} 张` },
    { key: 'ok' as const, label: '正常', count: hStats.ok, sub: '剩余 ≥ 30 天' },
    { key: 'warning' as const, label: '临期', count: hStats.warning, sub: '15–29 天内到期' },
    { key: 'critical' as const, label: '紧急', count: hStats.critical, sub: '不足 15 天到期' },
    { key: 'expired' as const, label: '已过期', count: hStats.expired, sub: '需立即处理' },
  ]
})

const distSegments = computed(() => {
  const total = Math.max(1, allCerts.value.length)
  const hStats = certHealth.value
  return [
    { key: 'ok', pct: (hStats.ok / total) * 100, color: '#22c55e', title: `正常 ${hStats.ok}` },
    { key: 'warning', pct: (hStats.warning / total) * 100, color: '#f59e0b', title: `临期 ${hStats.warning}` },
    { key: 'critical', pct: (hStats.critical / total) * 100, color: '#ef4444', title: `紧急 ${hStats.critical}` },
    { key: 'expired', pct: (hStats.expired / total) * 100, color: '#b91c1c', title: `已过期 ${hStats.expired}` },
  ].filter((s) => s.pct > 0)
})

const soonestCerts = computed(() => [...allCerts.value].sort(compareCertExpiry).slice(0, 4))

const totalBoundDomains = computed(() => {
  if (siteList.value.length) {
    const hosts = new Set<string>()
    for (const c of allCerts.value) for (const h of certBoundDomains(c)) hosts.add(h)
    return hosts.size
  }
  return allCerts.value.reduce((sum, c) => sum + Number(c.deployed_sites || 0), 0)
})

const totalDeployedSites = computed(() => allCerts.value.reduce((sum, c) => sum + Number(c.deployed_sites || 0), 0))

function toggleExpiryFilter(key: 'all' | 'ok' | 'warning' | 'critical' | 'expired') {
  expiryFilter.value = key === 'all' || expiryFilter.value === key ? 'all' : key
}

function focusCertInTable(domain: string) {
  expiryFilter.value = 'all'
  keyword.value = domain
  if (statusFilter.value) {
    statusFilter.value = null
    void certs.run()
  }
}

function resetCertFilters() {
  keyword.value = ''
  expiryFilter.value = 'all'
  if (statusFilter.value) {
    statusFilter.value = null
    void certs.run()
  }
}

interface SiteBindingRow {
  key: string
  site: Site
  name: string
  typeLabel: string
  domainsText: string
  ssl: boolean
  sslModeText: string
  forceHttps: boolean
  notAfter: string
  daysLeft: number | null
  hasExpiry: boolean
  issuer: string
  matchedCert: Certificate | null
  sortDays: number
}

const siteBindingRows = computed<SiteBindingRow[]>(() => {
  const all = allCerts.value
  return siteList.value
    .map((s) => {
      const info = siteSslMap.value[String(s.id)] || {}
      const certInfo = info.cert && typeof info.cert === 'object' ? info.cert : null
      const matchedCert = all.find((c) => {
        const patterns = certPatterns(c)
        return (s.domains || []).some((d) => patterns.some((p) => domainMatchesPattern(stripHostPort(d), p)))
      }) || null
      const ssl = !!s.ssl
      const daysLeft =
        certInfo && typeof certInfo.days_left === 'number'
          ? certInfo.days_left
          : matchedCert?.days_left !== undefined
            ? matchedCert.days_left
            : null
      const notAfter = (certInfo?.not_after as string) || matchedCert?.not_after || (matchedCert?.expires ? formatTime(matchedCert.expires) : '')
      const modeText = sslModeLabel(info.ssl_mode ?? s.ssl_mode, info.force_https ?? s.force_https, s.source)
      const forceHttps = Boolean(info.force_https ?? s.force_https)
      return {
        key: String(s.id),
        site: s,
        name: s.name,
        typeLabel: s.type === 'proxy' ? '反向代理' : s.type === 'php' ? 'PHP' : '静态网站',
        domainsText: (s.domains || []).join('、'),
        ssl,
        sslModeText: modeText || (ssl ? 'HTTPS' : ''),
        forceHttps,
        notAfter,
        daysLeft,
        hasExpiry: ssl && (daysLeft !== null || !!notAfter),
        issuer: (certInfo?.issuer as string) || matchedCert?.ca || matchedCert?.issuer || '-',
        matchedCert,
        sortDays: !ssl ? Number.POSITIVE_INFINITY : daysLeft === null ? Number.POSITIVE_INFINITY - 1000 : daysLeft,
      }
    })
    .sort((a, b) => a.sortDays - b.sortDays || a.name.localeCompare(b.name))
})

const filteredBindingRows = computed<SiteBindingRow[]>(() => {
  const q = bindingsKeyword.value.trim().toLowerCase()
  if (!q) return siteBindingRows.value
  return siteBindingRows.value.filter((r) =>
    `${r.name} ${r.domainsText} ${r.typeLabel} ${r.issuer} ${r.matchedCert?.domain || ''}`.toLowerCase().includes(q),
  )
})

const sslBoundSiteCount = computed(() => siteList.value.filter((s) => s.ssl).length)

async function loadSiteBindings() {
  loadingBindings.value = true
  try {
    const raw = await siteApi.list()
    const list = Array.isArray(raw) ? raw : []
    siteList.value = list
    const targets = list.filter((s) => s.ssl && s.source !== 'baota' && Number(s.id) > 0)
    const results = await Promise.all(
      targets.map(async (s) => {
        try {
          const r = await siteApi.ssl(s.id)
          return r && typeof r === 'object' && !Array.isArray(r) ? ([String(s.id), r] as const) : null
        } catch {
          return null
        }
      }),
    )
    const next: Record<string, Record<string, any>> = {}
    for (const item of results) if (item) next[item[0]] = item[1]
    siteSslMap.value = next
  } catch {
    siteList.value = []
  } finally {
    loadingBindings.value = false
  }
}

const accountOptions = computed(() => accounts.value.map((a) => ({ label: `${a.name}（${a.provider_name}）`, value: a.id })))
const zoneOptionsFor = (accountId: number | null) =>
  zones.value
    .filter((z) => !z.lost && z.authoritative && (!accountId || z.account_id === accountId))
    .map((z) => ({ label: z.domain, value: z.domain }))

const statusOptions = [
  { label: '已签发', value: 'issued' },
  { label: '签发中', value: 'issuing' },
  { label: '失败', value: 'failed' },
  { label: '已过期', value: 'expired' },
]

// ------------------------- 申请 -------------------------

const caOptions = [
  { label: "Let's Encrypt（正式签发限流时改用 ZeroSSL）", value: 'letsencrypt' },
  { label: 'ZeroSSL', value: 'zerossl' },
  { label: 'Google Trust Services', value: 'google' },
]

const defaultCaOptions = [
  { label: "Let's Encrypt", value: 'letsencrypt' },
  { label: 'ZeroSSL', value: 'zerossl' },
  { label: 'Google Trust Services', value: 'google' },
]

function caLabel(ca?: string) {
  if (ca === 'google') return 'Google Trust Services'
  if (ca === 'zerossl') return 'ZeroSSL'
  return "Let's Encrypt"
}

const googleReady = computed(() => Boolean(renewal.value?.google_registered || renewal.value?.google_eab_configured))
const googleStatusText = computed(() => {
  if (renewal.value?.google_registered) return '已注册'
  if (renewal.value?.google_eab_configured) return '已配置待注册'
  return '未配置'
})

const caModal = reactive({
  show: false,
  busy: false,
  loading: false,
  defaultCa: 'letsencrypt',
  email: '',
  googleRegistered: false,
  googleEabConfigured: false,
  googleEabKidMasked: '',
  eabKid: '',
  eabHmac: '',
  registerGoogle: true,
})

async function openCaSettings() {
  caModal.defaultCa = renewal.value?.default_ca || 'letsencrypt'
  caModal.email = renewal.value?.email || ''
  caModal.googleRegistered = Boolean(renewal.value?.google_registered)
  caModal.googleEabConfigured = Boolean(renewal.value?.google_eab_configured)
  caModal.googleEabKidMasked = renewal.value?.google_eab_kid || ''
  caModal.eabKid = ''
  caModal.eabHmac = ''
  caModal.registerGoogle = true
  caModal.show = true
  caModal.loading = true
  try {
    const s = await certApi.caSettings()
    caModal.defaultCa = s.default_ca || 'letsencrypt'
    caModal.email = s.email || ''
    caModal.googleRegistered = Boolean(s.google_registered)
    caModal.googleEabConfigured = Boolean(s.google_eab_configured)
    caModal.googleEabKidMasked = s.google_eab_kid || ''
  } catch {
    // 兼容旧版后端或测试桩，保留 renewal 中的状态
  } finally {
    caModal.loading = false
  }
}

async function saveCaSettings() {
  const kid = caModal.eabKid.trim()
  const hmac = caModal.eabHmac.trim()
  if ((kid && !hmac) || (!kid && hmac)) {
    message.warning('请同时填写 EAB Key ID 和 EAB HMAC Key')
    return
  }
  caModal.busy = true
  try {
    const body: Record<string, any> = {
      default_ca: caModal.defaultCa,
      email: caModal.email.trim(),
      register_google: caModal.registerGoogle,
    }
    if (kid && hmac) {
      body.google_eab_kid = kid
      body.google_eab_hmac = hmac
    }
    const res = await certApi.saveCaSettings(body)
    caModal.googleRegistered = Boolean(res.google_registered)
    caModal.googleEabConfigured = Boolean(res.google_eab_configured)
    caModal.googleEabKidMasked = res.google_eab_kid || ''
    caModal.eabKid = ''
    caModal.eabHmac = ''
    message.success(kid && res.google_registered ? 'Google Trust Services 账号注册成功' : 'CA 设置已保存')
    caModal.show = false
    await loadMeta()
  } catch (e) {
    message.error('保存 CA 设置失败：' + errorMessage(e))
  } finally {
    caModal.busy = false
  }
}

const issuer = reactive({
  show: false,
  busy: false,
  accountId: null as number | null,
  domains: [] as string[],
  email: '',
  ca: 'letsencrypt',
  keyType: 'ec-384',
  staging: false,
  force: false,
  applySites: true,
  result: '',
})

function openIssue() {
  issuer.accountId = accounts.value[0]?.id ?? null
  issuer.domains = []
  issuer.email = renewal.value?.email || ''
  issuer.ca = renewal.value?.default_ca || 'letsencrypt'
  issuer.staging = false
  issuer.force = false
  issuer.result = ''
  issuer.show = true
}

async function submitIssue() {
  if (!issuer.accountId) {
    message.warning('请选择 DNS 账号')
    return
  }
  if (!issuer.domains.length) {
    message.warning('请选择或填写至少一个域名')
    return
  }
  if (issuer.ca === 'google' && !googleReady.value) {
    message.warning('请先在 CA 设置中配置 Google Trust Services')
    return
  }
  issuer.busy = true
  issuer.result = ''
  try {
    const r = await certApi.issue({
      account_id: issuer.accountId,
      domains: issuer.domains,
      ca: issuer.ca,
      email: issuer.email.trim(),
      key_type: issuer.keyType,
      staging: issuer.staging,
      force: issuer.force,
      apply_sites: issuer.applySites,
    })
    const skipped = r.tasks.filter((t: any) => t.skipped)
    const createdTasks = r.tasks.filter((t: any) => !t.skipped)
    const created = createdTasks.length
    issuer.result = `已创建 ${created} 个签发任务` + (skipped.length ? `，${skipped.length} 个域名跳过：${skipped.map((s: any) => s.domain).join('、')}` : '')
    if (created) {
      message.success(`已创建 ${created} 个签发任务`)
      issuer.show = false
      await certs.run()
      tasks.openTaskCenter(createdTasks[0])
    } else {
      issuer.show = true
    }
  } catch (e) {
    message.error('申请失败：' + errorMessage(e))
  } finally {
    issuer.busy = false
  }
}

// ------------------------- 上传 -------------------------

const uploader = reactive({ show: false, busy: false, domain: '', cert: '', key: '', overwrite: false, deploy: true })

async function submitUpload() {
  uploader.busy = true
  try {
    const r = await certApi.upload({
      domain: uploader.domain,
      cert: uploader.cert,
      key: uploader.key,
      overwrite: uploader.overwrite,
      deploy: uploader.deploy,
    })
    message.success(
      r.deployed !== undefined
        ? `证书已上传：匹配站点 ${r.matched} 个，部署 ${r.deployed} 个${r.error ? '（' + r.error + '）' : ''}`
        : '证书已上传',
    )
    uploader.show = false
    uploader.cert = ''
    uploader.key = ''
    await certs.run()
  } catch (e) {
    message.error('上传失败：' + errorMessage(e))
  } finally {
    uploader.busy = false
  }
}

// ------------------------- 版本 / 操作 -------------------------

const versions = reactive({ show: false, cert: null as Certificate | null, rows: [] as any[], loading: false })

async function openVersions(row: Certificate) {
  versions.show = true
  versions.cert = row
  versions.loading = true
  try {
    versions.rows = await certApi.versions(row.id)
  } catch (e) {
    message.error('获取版本失败：' + errorMessage(e))
  } finally {
    versions.loading = false
  }
}

async function rollback(version: string) {
  if (!versions.cert) return
  try {
    await certApi.rollback(versions.cert.id, version)
    message.success(`已回滚到 ${version}，并重新部署到匹配站点`)
    await openVersions(versions.cert)
    await certs.run()
  } catch (e) {
    message.error('回滚失败：' + errorMessage(e))
  }
}

async function deploy(row: Certificate) {
  try {
    const r = await certApi.deploy(row.id)
    if (r.error) message.warning(`匹配 ${r.matched} 个站点，部署 ${r.deployed} 个：${r.error}`)
    else message.success(`匹配 ${r.matched} 个站点，成功部署 ${r.deployed} 个`)
    await certs.run()
  } catch (e) {
    message.error('部署失败：' + errorMessage(e))
  }
}

async function batchDeploy() {
  if (!checked.value.length) return
  try {
    const rows = await certApi.deployBatch(checked.value)
    const failed = rows.filter((r: any) => r.error)
    message.success(`批量部署完成：${rows.length} 张证书${failed.length ? `，${failed.length} 张有错误` : ''}`)
    checked.value = []
    await certs.run()
  } catch (e) {
    message.error('批量部署失败：' + errorMessage(e))
  }
}

async function batchRenew() {
  if (!checked.value.length) return
  try {
    const r = await certApi.renew({ ids: checked.value, key_type: 'ec-384' })
    const created = Array.isArray(r) ? r : [r]
    message.success(`已为 ${created.length} 张证书创建续期任务`)
    checked.value = []
    await certs.run()
    tasks.openTaskCenter(created[0])
  } catch (e) {
    message.error('续期失败：' + errorMessage(e))
  }
}

async function setAutoRenew(id: number, enabled: boolean) {
  updatingRenewal.add(id)
  try {
    await certApi.update(id, { auto_renew: enabled })
    const current = allCerts.value.find((cert) => cert.id === id)
    if (current) current.auto_renew = enabled
  } finally {
    updatingRenewal.delete(id)
  }
}

async function toggleAutoRenew(row: Certificate, value: boolean) {
  if (batchProgress.value || updatingRenewal.has(row.id) || row.provider === 'manual') return
  try {
    await setAutoRenew(row.id, value)
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
    await certs.run()
  }
}

async function batchAutoRenew(enabled: boolean) {
  if (batchProgress.value || updatingRenewal.size || !selectedCerts.value.length) return
  batchFailure.value = null
  try {
    const result = await runAutoRenewBatch(selectedCerts.value, enabled, setAutoRenew, (done, total) => {
      batchProgress.value = { enabled, done, total }
    })
    const failedIds = new Set(result.failures.map((failure) => failure.id))
    checked.value = selectedCerts.value.filter((cert) => failedIds.has(cert.id)).map((cert) => cert.id)
    const action = enabled ? '开启' : '关闭'
    const summary = `批量${action}自动续期完成，成功 ${result.succeeded} 张，跳过 ${result.skipped} 张，失败 ${result.failures.length} 张`
    if (result.failures.length) {
      batchFailure.value = {
        summary,
        details: result.failures.map(({ domain, error }) => `${domain} · ${errorMessage(error)}`),
      }
    } else {
      message.success(summary)
    }
    await certs.run()
  } finally {
    batchProgress.value = null
  }
}

function bindPanel(row: Certificate) {
  dialog.warning({
    title: '绑定为面板证书',
    content: `将面板 HTTPS 证书切换为 ${row.domain} 的证书，监听会立即重绑。确认继续？`,
    positiveText: '绑定',
    negativeText: '取消',
    onPositiveClick: async () => {
      try {
        await certApi.bindPanel(row.id)
        message.success('面板证书已更新')
      } catch (e) {
        message.error('绑定失败：' + errorMessage(e))
      }
    },
  })
}

async function remove(row: Certificate) {
  try {
    await certApi.remove(row.id)
    message.success('证书已删除')
    await certs.run()
  } catch (e) {
    message.error('删除失败：' + errorMessage(e))
  }
}

function download(row: Certificate, type: 'cert' | 'key') {
  window.open(apiUrl(`/api/certificates/${row.id}/download`, { type: type === 'key' ? 'key' : undefined }), '_blank')
}

const narrowTable = ref(false)
let narrowViewport: MediaQueryList
function updateTableLayout() {
  narrowTable.value = narrowViewport.matches
}

function renderOrders(row: Certificate) {
  return h(CertificateOrders, { key: row.id, cert: row, fallbackOrders: ordersByCert.value.get(row.id) })
}

const columns = computed<DataTableColumns<Certificate>>(() => [
  { type: 'selection', disabled: () => !!batchProgress.value },
  {
    title: '域名',
    key: 'domain',
    minWidth: narrowTable.value ? 236 : 220,
    render: (row) =>
      h('div', { style: 'overflow-wrap: anywhere' }, [
        h('div', { class: 'cert-domain' }, row.domain),
        h('div', { class: 'ws-muted cert-sub' }, row.covers),
        narrowTable.value ? h('div', { style: 'margin-top: 6px' }, [renderOrders(row)]) : null,
      ]),
  },
  ...(narrowTable.value ? [] : [
    { title: '状态 / ACME 订单', key: 'status', minWidth: 240, render: renderOrders },
  ]),
  {
    title: '服务商 / CA',
    key: 'provider',
    minWidth: 190,
    render: (row) =>
      h('div', null, [
        h('div', null, row.account_name ? `${row.provider_name} · ${row.account_name}` : row.provider_name || row.provider),
        h('div', { class: 'ws-muted cert-sub' }, [row.ca || row.issuer || '-', row.algorithm ? ` · ${row.algorithm}` : ''].join('')),
      ]),
  },
  {
    title: '到期',
    key: 'expires',
    minWidth: 180,
    defaultSortOrder: 'ascend',
    sorter: (a, b) => compareCertExpiry(a, b),
    render: (row) =>
      h('div', { class: 'cert-expiry-cell' }, [
        h('div', { class: 'cert-not-after ws-num' }, row.not_after || (row.expires ? formatTime(row.expires) : '-')),
        h('div', { class: 'cert-expiry-badge-wrap' }, [
          h(ExpiryBadge, {
            daysLeft: row.days_left,
            expires: row.expires,
            notAfter: row.not_after,
            status: row.status,
            size: 'small',
          }),
        ]),
      ]),
  },
  {
    title: '绑定 / 部署',
    key: 'deployed_sites',
    width: 130,
    sorter: (a, b) => boundDomainCountOf(a) - boundDomainCountOf(b) || Number(a.deployed_sites || 0) - Number(b.deployed_sites || 0),
    render: (row) =>
      h(
        'div',
        {
          class: 'cert-bind-cell',
          title: certBoundDomains(row).length ? `覆盖绑定域名：${certBoundDomains(row).join('、')}` : '证书绑定与部署站点数量',
        },
        [
          h('div', { class: 'cert-bound-domains ws-num' }, `绑定域名 ${boundDomainCountOf(row)}`),
          h('div', { class: 'ws-muted cert-sub ws-num' }, `部署站点 ${row.deployed_sites ?? 0}`),
        ],
      ),
  },
  {
    title: '自动续期',
    key: 'auto_renew',
    width: 110,
    render: (row) =>
      h(NSwitch, {
        value: row.auto_renew,
        size: 'small',
        loading: updatingRenewal.has(row.id),
        disabled: row.provider === 'manual' || !!batchProgress.value,
        'aria-label': `${row.domain} 自动续期`,
        'onUpdate:value': (v: boolean) => toggleAutoRenew(row, v),
      }),
  },
  {
    title: '操作',
    key: 'actions',
    width: 330,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, {
        default: () => [
          h(NButton, { size: 'tiny', secondary: true, onClick: () => deploy(row) }, { icon: () => h(ServerCog, { size: 13 }), default: () => '部署' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => openVersions(row) }, { icon: () => h(History, { size: 13 }), default: () => '版本' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => download(row, 'cert') }, { icon: () => h(Download, { size: 13 }), default: () => '证书' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => download(row, 'key') }, { icon: () => h(KeyRound, { size: 13 }), default: () => '私钥' }),
          h(NButton, { size: 'tiny', quaternary: true, onClick: () => bindPanel(row) }, { icon: () => h(ShieldCheck, { size: 13 }), default: () => '面板' }),
          h(
            NPopconfirm,
            { onPositiveClick: () => remove(row) },
            {
              trigger: () => h(NButton, { size: 'tiny', quaternary: true, type: 'error' }, { icon: () => h(Trash2, { size: 13 }), default: () => '删除' }),
              default: () => `删除 ${row.domain} 的证书及全部版本，已部署站点将保留现有证书文件。确认删除？`,
            },
          ),
        ],
      }),
  },
])

async function loadRenewal() {
  try {
    renewal.value = await certApi.renewal()
  } catch (e) {
    message.error('加载续期信息失败：' + errorMessage(e))
  }
}

async function loadMeta() {
  try {
    const [acc, zn] = await Promise.all([dnsApi.accounts(), dnsApi.zones(), loadRenewal()])
    accounts.value = acc
    zones.value = zn
  } catch (e) {
    message.error('加载基础数据失败：' + errorMessage(e))
  }
}

// 有证书处于签发中时自动刷新列表，全部签发结束后自动停止轮询。
const hasIssuing = computed(() => (certs.data.value || []).some((c) => c.status === 'issuing'))
let issuingTimer: number | null = null
function stopIssuingPoll() {
  if (issuingTimer !== null) {
    window.clearInterval(issuingTimer)
    issuingTimer = null
  }
}
watch(hasIssuing, (on) => {
  stopIssuingPoll()
  if (!on) {
    if (renewal.value?.acme_orders) void loadRenewal()
    return
  }
  issuingTimer = window.setInterval(() => {
    if (!document.hidden) void certs.poll()
  }, 3000)
})
onBeforeUnmount(stopIssuingPoll)

// 从站点 SSL 页签跳转过来时，按域名匹配托管域名（子域名归到主域名）并预填申请表单。
function openIssueFromSite(host: string) {
  const name = host.replace(/:\d+$/, '').toLowerCase()
  if (!accounts.value.length) {
    message.info('请先添加 DNS 账号，面板会自动同步域名')
    return
  }
  const zone = zones.value
    .filter((z) => !z.lost && z.authoritative)
    .find((z) => name === z.domain || name.endsWith('.' + z.domain))
  if (!zone) {
    message.info(`未找到 ${name} 对应的托管域名，请手动选择域名，或先到「域名列表」同步`)
    return
  }
  openIssue()
  issuer.accountId = zone.account_id
  issuer.domains = [zone.domain]
}

const bindingColumns = computed<DataTableColumns<SiteBindingRow>>(() => [
  {
    title: '站点',
    key: 'name',
    minWidth: 160,
    render: (row) =>
      h('div', null, [
        h('div', { style: 'font-weight: 500' }, row.name),
        h('div', { class: 'ws-muted cert-sub' }, row.typeLabel),
      ]),
  },
  { title: '绑定域名', key: 'domainsText', minWidth: 220, render: (row) => row.domainsText || '-' },
  {
    title: 'SSL 模式',
    key: 'sslModeText',
    width: 150,
    render: (row) =>
      h(NSpace, { size: 4 }, () => {
        if (!row.ssl) return [h(NTag, { size: 'small', bordered: false, type: 'default' }, () => '未开启 HTTPS')]
        const tags = [
          h(NTag, { size: 'small', bordered: false, type: 'info' }, () => row.sslModeText || 'HTTPS'),
        ]
        if (row.forceHttps) tags.push(h(NTag, { size: 'small', bordered: false, type: 'warning' }, () => '强制 HTTPS'))
        return tags
      }),
  },
  {
    title: '证书到期',
    key: 'notAfter',
    minWidth: 200,
    render: (row) =>
      row.ssl
        ? h('div', null, [
            h('div', { class: 'cert-sub ws-num' }, row.notAfter || '有效期读取中…'),
            h('div', { style: 'margin-top: 4px' }, [
              h(ExpiryBadge, {
                daysLeft: row.daysLeft ?? undefined,
                notAfter: row.daysLeft === null ? row.notAfter : undefined,
                size: 'small',
              }),
            ]),
          ])
        : h('span', { class: 'ws-muted' }, '—'),
  },
  {
    title: '关联证书',
    key: 'matchedCert',
    minWidth: 150,
    render: (row) =>
      row.matchedCert
        ? h(
            'button',
            {
              type: 'button',
              class: 'ws-link cert-link-btn',
              title: '在上方证书列表中定位该证书',
              onClick: () => focusCertInTable(row.matchedCert!.domain),
            },
            row.matchedCert.domain,
          )
        : h('span', { class: 'ws-muted' }, '站点本地证书'),
  },
])

function refreshCerts() {
  void certs.run()
  void loadRenewal()
}

function onGlobalRefresh() {
  refreshCerts()
  void loadSiteBindings()
}

onBeforeUnmount(() => {
  window.removeEventListener('ws:refresh', onGlobalRefresh)
  narrowViewport?.removeEventListener('change', updateTableLayout)
})

onMounted(async () => {
  narrowViewport = window.matchMedia('(max-width: 720px)')
  narrowViewport.addEventListener('change', updateTableLayout)
  updateTableLayout()
  window.addEventListener('ws:refresh', onGlobalRefresh)
  void loadSiteBindings()
  await loadMeta()
  await certs.run()
  const issue = typeof route.query.issue === 'string' ? route.query.issue.trim() : ''
  if (issue) {
    openIssueFromSite(issue)
    // 清掉查询参数，之后刷新页面不会再次弹出申请窗口。
    void router.replace({ path: route.path, query: {} })
  }
})
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">证书列表</h1>
        <div class="ws-muted head-sub">
          添加 DNS 账号并同步域名后，勾选要申请证书的<router-link class="ws-link" to="/domains/zones">托管域名</router-link>。可在列表中批量调整自动续期，或前往<router-link class="ws-link" to="/sites">网站管理</router-link>查看部署情况。
        </div>
      </div>
      <n-space>
        <n-button secondary @click="refreshCerts">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button secondary @click="uploader.show = true">
          <template #icon><Upload :size="15" /></template>
          上传证书
        </n-button>
        <n-button type="primary" :disabled="!accounts.length" @click="openIssue">
          <template #icon><Plus :size="15" /></template>
          申请证书
        </n-button>
      </n-space>
    </div>

    <n-alert v-if="!accounts.length" type="info" :show-icon="true" style="margin-bottom: 12px">
      还没有 DNS 账号。<router-link class="ws-link" to="/domains/accounts">添加 DNS 账号</router-link>并同步域名后，在弹窗中勾选需要申请证书的域名；未勾选的域名不会自动签发。
    </n-alert>
    <n-alert v-if="certs.error.value" type="error" :show-icon="true" style="margin-bottom: 12px">{{ certs.error.value }}</n-alert>

    <n-card v-if="renewal" :bordered="true" size="small" style="margin-bottom: 12px">
      <div class="renew-bar">
        <span>acme.sh：{{ renewal.acme_installed ? `已安装（固定版本 ${renewal.acme_version}）` : `未安装（首次签发时自动安装 ${renewal.acme_version}）` }}</span>
        <span>默认 CA：{{ caLabel(renewal.default_ca) }}</span>
        <span>Google Trust Services：{{ googleStatusText }}</span>
        <span>兜底续期：{{ renewal.timer_installed ? 'systemd timer 已启用' : renewal.cron_installed ? 'cron 已启用' : '未启用（面板内置调度仍会每日检查）' }}</span>
        <n-button size="tiny" secondary @click="openCaSettings">CA 设置</n-button>
        <n-button v-if="!renewal.timer_installed && !renewal.cron_installed" size="tiny" secondary @click="certApi.installRenewal().then(() => loadMeta())">
          安装兜底定时器
        </n-button>
      </div>
    </n-card>

    <n-card
      v-if="allCerts.length"
      :bordered="true"
      size="small"
      class="cert-health-card"
      data-testid="cert-health-summary"
      style="margin-bottom: 12px"
      content-style="padding: 12px 14px"
    >
      <div class="health-head">
        <div class="health-title-wrap">
          <span class="health-title">证书到期健康度</span>
          <span class="ws-muted health-sub">按剩余天数从近到远排序 · 点击卡片即时筛选</span>
        </div>
        <div class="health-bind-stats ws-muted">
          <span>绑定域名 <strong class="bind-num ws-num">{{ totalBoundDomains }}</strong></span>
          <span>托管证书部署站点 <strong class="bind-num ws-num">{{ totalDeployedSites }}</strong></span>
          <span>开启 HTTPS 站点 <strong class="bind-num ws-num">{{ sslBoundSiteCount }}</strong></span>
        </div>
      </div>
      <div class="health-stats-grid">
        <button
          v-for="tile in healthTiles"
          :key="tile.key"
          type="button"
          class="health-stat"
          :class="[`tone-${tile.key}`, { active: expiryFilter === tile.key }]"
          :data-bucket="tile.key"
          @click="toggleExpiryFilter(tile.key)"
        >
          <span class="health-stat-label">{{ tile.label }}</span>
          <span class="health-stat-val ws-num">{{ tile.count }}</span>
          <span class="ws-muted health-stat-sub">{{ tile.sub }}</span>
        </button>
      </div>
      <div class="health-dist-bar" aria-hidden="true">
        <div
          v-for="seg in distSegments"
          :key="seg.key"
          class="health-dist-seg"
          :style="{ width: seg.pct + '%', background: seg.color }"
          :title="seg.title"
        />
      </div>
      <div v-if="soonestCerts.length" class="soonest-strip">
        <span class="ws-muted soonest-label">最快到期优先：</span>
        <button
          v-for="c in soonestCerts"
          :key="c.id"
          type="button"
          class="soonest-chip"
          :title="`点击在下方证书列表中查看 ${c.domain}`"
          @click="focusCertInTable(c.domain)"
        >
          <span class="soonest-domain">{{ c.domain }}（{{ boundDomainCountOf(c) }} 个绑定域）</span>
          <ExpiryBadge :days-left="c.days_left" :expires="c.expires" :not-after="c.not_after" :status="c.status" size="tiny" />
        </button>
      </div>
    </n-card>

    <n-card :bordered="true" content-style="padding: 12px" class="cert-main-card">
      <div class="toolbar">
        <n-space align="center">
          <n-select v-model:value="statusFilter" :options="statusOptions" placeholder="状态" clearable style="width: 140px" @update:value="certs.run()" />
          <n-input v-model:value="keyword" placeholder="搜索域名" clearable style="width: 220px" title="即时筛选域名、SAN、CA 或服务商；回车查询服务端" @keyup.enter="certs.run()" />
          <n-button quaternary @click="certs.run()">查询</n-button>
          <n-tag v-if="expiryFilter !== 'all'" size="small" type="warning" closable :bordered="false" class="active-expiry-filter" @close="expiryFilter = 'all'">
            {{ expiryFilterNames[expiryFilter] }}
          </n-tag>
        </n-space>
        <n-space align="center" :size="8">
          <span class="ws-muted cert-filter-summary ws-num">显示 {{ displayCerts.length }} / {{ allCerts.length }} 张 · 最快到期在前</span>
          <n-button v-if="keyword || expiryFilter !== 'all'" size="tiny" quaternary class="reset-cert-filter" @click="resetCertFilters">重置筛选</n-button>
        </n-space>
      </div>
      <div v-if="checked.length || batchProgress" class="batch-bar">
        <span v-if="batchProgress" class="ws-num" role="status">
          正在{{ batchProgress.enabled ? '开启' : '关闭' }}自动续期 · {{ batchProgress.done }} / {{ batchProgress.total }}
        </span>
        <span v-else class="ws-num">
          已选 {{ checked.length }} 张
          <span v-if="manualCount" class="ws-muted"> · {{ manualCount }} 张手动证书不支持自动续期</span>
        </span>
        <n-button size="small" secondary type="primary" :disabled="!!batchProgress || !!updatingRenewal.size || !canEnable" @click="batchAutoRenew(true)">
          批量开启自动续期
        </n-button>
        <n-button size="small" secondary type="warning" :disabled="!!batchProgress || !!updatingRenewal.size || !canDisable" @click="batchAutoRenew(false)">
          批量关闭自动续期
        </n-button>
        <n-button size="small" secondary :disabled="!!batchProgress" @click="batchRenew">
          <template #icon><RotateCw :size="15" /></template>
          续期选中（{{ checked.length }}）
        </n-button>
        <n-button size="small" secondary :disabled="!!batchProgress" @click="batchDeploy">
          <template #icon><ServerCog :size="15" /></template>
          部署选中
        </n-button>
      </div>
      <n-alert v-if="batchFailure" type="warning" closable style="margin-top: 12px" @close="batchFailure = null">
        <div role="status">{{ batchFailure.summary }}</div>
        <ul class="batch-errors">
          <li v-for="(detail, index) in batchFailure.details" :key="index">{{ detail }}</li>
        </ul>
      </n-alert>
      <n-data-table
        v-model:checked-row-keys="checked"
        :columns="columns"
        :data="displayCerts"
        :loading="certs.loading.value"
        :row-key="(r: Certificate) => r.id"
        :scroll-x="narrowTable ? 1220 : 1440"
        size="small"
        style="margin-top: 12px; min-height: 240px"
      >
        <template #empty>{{ keyword || statusFilter || expiryFilter !== 'all' ? '没有符合筛选条件的证书' : '暂无证书，可申请或上传证书' }}</template>
      </n-data-table>
    </n-card>

    <n-card
      v-if="siteList.length"
      :bordered="true"
      size="small"
      class="cert-bindings-card"
      style="margin-top: 12px"
      content-style="padding: 12px"
    >
      <div class="bindings-head">
        <div class="bindings-title-wrap">
          <strong>站点证书绑定（{{ siteBindingRows.length }}）</strong>
          <span class="ws-muted bindings-sub">对应 {{ siteBindingRows.length }} 个站点域名绑定关系（{{ sslBoundSiteCount }} 个已开启 HTTPS），按证书到期优先排列</span>
        </div>
        <n-input v-model:value="bindingsKeyword" size="small" clearable placeholder="搜索绑定域名或站点" style="width: 220px" />
      </div>
      <n-data-table
        class="bindings-table"
        :columns="bindingColumns"
        :data="filteredBindingRows"
        :loading="loadingBindings && !filteredBindingRows.length"
        :row-key="(r: SiteBindingRow) => r.key"
        :pagination="false"
        size="small"
        style="margin-top: 10px"
      />
    </n-card>

    <!-- 申请证书 -->
    <n-modal v-model:show="issuer.show" preset="card" title="申请证书（DNS-01）" style="width: min(560px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="DNS 账号">
          <n-select v-model:value="issuer.accountId" :options="accountOptions" />
        </n-form-item>
        <n-form-item label="域名（每个域名签发 主域名 + 泛域名 证书）">
          <n-select
            v-model:value="issuer.domains"
            multiple
            filterable
            tag
            :options="zoneOptionsFor(issuer.accountId)"
            placeholder="选择已同步域名，或直接输入域名"
          />
        </n-form-item>
        <n-form-item label="证书颁发机构">
          <n-select
            v-model:value="issuer.ca"
            :options="caOptions"
            @update:value="issuer.staging = false"
          />
        </n-form-item>
        <n-alert
          v-if="issuer.ca === 'google' && !googleReady"
          type="warning"
          :show-icon="true"
          style="margin-bottom: 12px"
        >
          <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px">
            <span>尚未配置 Google Trust Services EAB 凭据，请先完成配置。</span>
            <n-button size="tiny" secondary @click="openCaSettings">CA 设置</n-button>
          </div>
        </n-alert>
        <n-form-item label="ACME 联系邮箱（可选）">
          <n-input
            v-model:value="issuer.email"
            :placeholder="issuer.domains.length === 1 ? 'admin@' + issuer.domains[0] : '默认按每个域名使用 admin@域名'"
          />
        </n-form-item>
        <n-form-item label="密钥类型">
          <n-select
            v-model:value="issuer.keyType"
            :options="[
              { label: 'ECC P-384（推荐）', value: 'ec-384' },
              { label: 'ECC P-256', value: 'ec-256' },
              { label: 'RSA 3072', value: 'rsa3072' },
              { label: 'RSA 2048', value: 'rsa2048' },
              { label: 'RSA 4096', value: 'rsa4096' },
            ]"
          />
        </n-form-item>
        <n-form-item v-if="issuer.ca === 'letsencrypt'" label="使用 Let's Encrypt 测试环境">
          <n-switch v-model:value="issuer.staging" />
        </n-form-item>
        <n-form-item label="强制重新签发（已有有效证书时也签发）">
          <n-switch v-model:value="issuer.force" />
        </n-form-item>
        <n-form-item label="签发后自动部署到匹配站点">
          <n-switch v-model:value="issuer.applySites" />
        </n-form-item>
      </n-form>
      <n-alert v-if="issuer.result" type="info" :show-icon="true">{{ issuer.result }}</n-alert>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="issuer.show = false">取消</n-button>
          <n-button type="primary" :loading="issuer.busy" @click="submitIssue">开始申请</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- CA 设置 -->
    <n-modal v-model:show="caModal.show" preset="card" title="CA 设置（ACME）" style="width: min(580px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="默认证书颁发机构（CA）">
          <n-select v-model:value="caModal.defaultCa" :options="defaultCaOptions" />
        </n-form-item>
        <n-form-item label="默认 ACME 联系邮箱（可选）">
          <n-input v-model:value="caModal.email" placeholder="留空则按域名使用 admin@域名" />
        </n-form-item>
        <n-alert type="info" :show-icon="true" style="margin-bottom: 12px">
          <div>
            Google Trust Services 状态：
            <strong>{{ caModal.googleRegistered ? '已注册' : caModal.googleEabConfigured ? '已保存 EAB（待注册）' : '未配置' }}</strong>
            <span v-if="caModal.googleEabKidMasked" class="ws-mono">（KID：{{ caModal.googleEabKidMasked }}）</span>
          </div>
          <div style="font-size: 12px; margin-top: 4px">
            获取方式：在 Google Cloud 执行
            <code class="ws-mono">gcloud publicca external-account-keys create</code>
            获取一次性凭据，7 天内完成注册。注册后使用本机账号私钥签发和续期。
          </div>
        </n-alert>
        <n-alert v-if="caModal.googleRegistered && caModal.eabKid" type="warning">
          保存新凭据会更换本机的 Google ACME 账号，原账号将不再用于续期。
        </n-alert>
        <n-form-item label="Google EAB Key ID">
          <n-input v-model:value="caModal.eabKid" placeholder="填入 keyId（留空保持现有配置）" autocomplete="off" />
        </n-form-item>
        <n-form-item label="Google EAB HMAC Key">
          <n-input
            v-model:value="caModal.eabHmac"
            type="password"
            show-password-on="click"
            placeholder="填入 b64MacKey（加密保存，留空保持现有配置）"
            autocomplete="off"
          />
        </n-form-item>
        <n-form-item v-if="!caModal.googleRegistered" label="保存时立即注册并验证 Google 账号">
          <n-switch v-model:value="caModal.registerGoogle" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="caModal.show = false">取消</n-button>
          <n-button type="primary" :loading="caModal.busy" :disabled="caModal.loading" @click="saveCaSettings">保存</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 上传证书 -->
    <n-modal v-model:show="uploader.show" preset="card" title="手动上传 PEM 证书" style="width: min(620px, 94vw)">
      <n-form label-placement="top">
        <n-form-item label="主域名">
          <n-input v-model:value="uploader.domain" placeholder="例如 example.com（证书必须覆盖该域名）" />
        </n-form-item>
        <n-form-item label="证书（fullchain.pem）">
          <n-input v-model:value="uploader.cert" type="textarea" :rows="6" placeholder="-----BEGIN CERTIFICATE-----" />
        </n-form-item>
        <n-form-item label="私钥（privkey.pem）">
          <n-input v-model:value="uploader.key" type="textarea" :rows="6" placeholder="-----BEGIN PRIVATE KEY-----" />
        </n-form-item>
        <n-form-item label="覆盖已有的自动管理证书">
          <n-switch v-model:value="uploader.overwrite" />
        </n-form-item>
        <n-form-item label="上传后部署到匹配站点">
          <n-switch v-model:value="uploader.deploy" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button quaternary @click="uploader.show = false">取消</n-button>
          <n-button type="primary" :loading="uploader.busy" @click="submitUpload">上传</n-button>
        </n-space>
      </template>
    </n-modal>

    <!-- 版本 -->
    <n-drawer v-model:show="versions.show" placement="right" width="min(520px, 100vw)">
      <n-drawer-content :title="`证书版本 · ${versions.cert?.domain || ''}`" :native-scrollbar="false">
        <n-alert v-if="versions.cert" type="info" :show-icon="true" style="margin-bottom: 12px">
          <div>下次续期：{{ versions.cert.next_renew ? formatTime(versions.cert.next_renew) : '未安排' }}</div>
          <div>上次续期：{{ versions.cert.last_renew ? formatTime(versions.cert.last_renew) : '-' }} {{ versions.cert.last_renew_result || '' }}</div>
        </n-alert>
        <div v-for="v in versions.rows" :key="v.version" class="ver-item">
          <div class="ver-head">
            <span class="ws-mono">{{ v.version }}</span>
            <n-tag v-if="v.active" size="small" type="success" :bordered="false">当前版本</n-tag>
            <span class="ws-muted">{{ v.created ? formatTime(v.created) : '' }}</span>
          </div>
          <div class="ws-muted ver-sub">到期：{{ v.expires ? formatTime(v.expires) : '-' }}</div>
          <div class="ws-muted ver-sub ws-mono">{{ v.fingerprint || '' }}</div>
          <n-button v-if="!v.active" size="tiny" secondary style="margin-top: 6px" @click="rollback(v.version)">回滚到此版本</n-button>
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
.cert-domain {
  font-weight: 500;
}
.cert-sub {
  font-size: 12px;
}
.renew-bar {
  display: flex;
  align-items: center;
  gap: 18px;
  flex-wrap: wrap;
  font-size: 13px;
  color: var(--ws-text-2);
}
.toolbar {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.batch-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
  padding: 10px;
  border-radius: 8px;
  background: var(--ws-bg-soft);
  font-size: 13px;
}
.batch-errors {
  margin: 4px 0 0;
  padding-left: 18px;
  overflow-wrap: anywhere;
  max-height: 160px;
  overflow-y: auto;
}
.ver-item {
  padding: 10px 0;
  border-bottom: 1px solid var(--ws-border);
}
.ver-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.ver-sub {
  font-size: 12px;
  margin-top: 2px;
  word-break: break-all;
}
.health-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}
.health-title-wrap {
  display: flex;
  align-items: baseline;
  gap: 10px;
  flex-wrap: wrap;
}
.health-title {
  font-size: 14px;
  font-weight: 600;
}
.health-sub {
  font-size: 12px;
}
.health-bind-stats {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
  font-size: 12.5px;
}
.bind-num {
  color: var(--ws-text);
  font-size: 14px;
  margin-left: 2px;
}
.health-stats-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(110px, 1fr));
  gap: 10px;
}
.health-stat {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  padding: 8px 12px;
  border-radius: 8px;
  border: 1px solid var(--ws-border);
  background: var(--ws-bg-soft);
  cursor: pointer;
  text-align: left;
  color: var(--ws-text);
  transition: border-color 0.12s, background 0.12s, box-shadow 0.12s;
}
.health-stat:hover {
  border-color: var(--ws-primary);
}
.health-stat.active {
  border-color: var(--ws-primary);
  box-shadow: 0 0 0 1px var(--ws-primary);
  background: var(--ws-bg-card);
}
.health-stat-label {
  font-size: 12.5px;
  font-weight: 600;
}
.health-stat-val {
  font-size: 22px;
  font-weight: 700;
  line-height: 1.25;
}
.health-stat-sub {
  font-size: 11.5px;
}
.tone-ok .health-stat-val,
.tone-ok .health-stat-label {
  color: #16a34a;
}
.tone-warning .health-stat-val,
.tone-warning .health-stat-label {
  color: #d97706;
}
.tone-critical .health-stat-val,
.tone-critical .health-stat-label {
  color: #dc2626;
}
.tone-expired .health-stat-val,
.tone-expired .health-stat-label {
  color: #b91c1c;
}
.health-dist-bar {
  display: flex;
  height: 5px;
  border-radius: 4px;
  overflow: hidden;
  background: var(--ws-bg-soft);
  margin-top: 10px;
  gap: 1px;
}
.health-dist-seg {
  height: 100%;
  transition: width 0.2s ease;
}
.soonest-strip {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-top: 10px;
}
.soonest-label {
  font-size: 12px;
  flex: none;
}
.soonest-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 8px;
  border-radius: 6px;
  border: 1px solid var(--ws-border);
  background: var(--ws-bg-soft);
  cursor: pointer;
  color: var(--ws-text);
  font-size: 12px;
}
.soonest-chip:hover {
  border-color: var(--ws-primary);
  background: var(--ws-bg-card);
}
.soonest-domain {
  font-weight: 500;
}
.cert-expiry-badge-wrap {
  margin-top: 4px;
}
.cert-bound-domains {
  font-weight: 500;
  font-size: 12.5px;
}
.bindings-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.bindings-title-wrap {
  display: flex;
  align-items: baseline;
  gap: 10px;
  flex-wrap: wrap;
}
.bindings-sub {
  font-size: 12px;
}
.cert-link-btn {
  background: none;
  border: none;
  padding: 0;
  font-size: 13px;
  cursor: pointer;
}
@media (max-width: 900px) {
  .health-stats-grid {
    grid-template-columns: repeat(2, minmax(120px, 1fr));
  }
}
</style>

<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, reactive, ref, shallowRef, watch } from 'vue'
import { RouterLink } from 'vue-router'
import {
  NAlert, NButton, NCard, NCheckbox, NDataTable, NDescriptions, NDescriptionsItem, NDrawer, NDrawerContent,
  NEmpty, NForm, NFormItem, NInput, NInputNumber, NModal, NPopconfirm, NRadioButton, NRadioGroup, NSelect,
  NSpace, NSpin, NSwitch, NTabPane, NTabs, NTag, useMessage, type DataTableColumns,
} from 'naive-ui'
import { ArrowDownLeft, ArrowUpRight, Cable, Download, Network, RefreshCw, Server, ShieldCheck } from 'lucide-vue-next'
import {
  frpsApi, type FrpsAction, type FrpsConfig, type FrpsLink, type FrpsProxy, type FrpsReleases,
  type FrpsSite, type FrpsStatus,
} from '../../api/frps'
import { api, type TaskItem } from '../../api'
import { ApiError, formatTime } from '../../api/client'
import CodeEditor from '../../components/CodeEditor.vue'
import { isTaskActive, useTaskStore } from '../../stores/tasks'
import { useThemeStore } from '../../stores/theme'
import {
  buildTrafficOption, filterProxies, formatBytes, formatDiscoveryLabel, formatGatewaySummary, formatSaveConfigMessage,
  formatTrafficSummary, gatewayPort, hasNewerVersion, portConflictCheck, webGatewayPortWarnings,
  portFields, proxyDomains, proxyRemotePort, proxyStatusMeta, proxyTypeMeta, proxyTypes, sanitizeSiteName,
  suggestProxyDomain, suggestProxyTarget, validateMirrorUrl, type FrpsPortConfig,
} from '../../utils/frps'

const message = useMessage()
const theme = useThemeStore()
const tasksStore = useTaskStore()
const tab = ref('proxies')
const status = shallowRef<FrpsStatus>()
const proxies = shallowRef<FrpsProxy[]>([])
const links = shallowRef<FrpsLink[]>([])
const loading = ref(false)
const statusError = ref(false)
const proxyError = ref(false)
const linksError = ref(false)
const autoRefresh = ref(true)
const busy = ref('')
const taskId = ref('')
const pending = computed(() => !!busy.value || !!taskId.value)
const compact = ref(false)
let smallScreen: MediaQueryList
let disposed = false
let refreshSeq = 0
let interval: number | undefined

// 旧版状态没有 web_server_enabled，仍按管理接口的实际可达性处理。
const adminDisabled = computed(() => status.value?.web_server_enabled === false)
const canEnableAdmin = computed(() => status.value?.installed && status.value.running && adminDisabled.value)
const webServer = computed(() => status.value?.web_server)
const discoveryLabel = computed(() => formatDiscoveryLabel(status.value?.discovery_source, status.value?.managed))
const info = computed(() => status.value?.running && !adminDisabled.value && !status.value.pending_restart ? status.value.server_info : undefined)
const summary = computed(() => status.value?.config_summary)
const ports = computed<FrpsPortConfig>(() => {
  const configured = status.value?.ports
  const p = { ...summary.value, ...(Array.isArray(configured) ? {} : configured) }
  const s = info.value
  return {
    bind_port: s?.bindPort ?? p.bind_port,
    vhost_http_port: s?.vhostHTTPPort ?? p.vhost_http_port,
    vhost_https_port: s?.vhostHTTPSPort ?? p.vhost_https_port,
    kcp_bind_port: s?.kcpBindPort ?? p.kcp_bind_port,
    quic_bind_port: s?.quicBindPort ?? p.quic_bind_port,
    web_server_port: s?.webServerPort ?? p.web_server_port,
  }
})
const subDomainHost = computed(() => info.value?.subDomainHost || summary.value?.sub_domain_host || '')
const adminAddr = computed(() => info.value?.webServerAddr || summary.value?.web_server_addr || '127.0.0.1')
const version = computed(() => status.value?.version || info.value?.version || '')
const reachable = computed(() => status.value?.running && !adminDisabled.value && !status.value.pending_restart && status.value.admin_reachable)
const portLabel = (port?: number) => port == null ? '—' : port || '未启用'
const versionLabel = (v: string) => v ? 'v' + v.replace(/^v/, '') : '—'
const bytesLabel = (n?: number) => n == null ? '—' : formatBytes(n)
const metrics = computed(() => [
  { label: '客户端数', value: info.value?.clientCounts ?? '—', icon: Network },
  { label: '当前连接', value: info.value?.curConns ?? '—', icon: Cable },
  { label: '总入站流量', value: bytesLabel(info.value?.totalTrafficIn), icon: ArrowDownLeft },
  { label: '总出站流量', value: bytesLabel(info.value?.totalTrafficOut), icon: ArrowUpRight },
  { label: '管理端口', value: adminDisabled.value ? '未开启' : portLabel(ports.value.web_server_port), icon: ShieldCheck },
  { label: '监听端口', value: portLabel(ports.value.bind_port), icon: Server },
])

function firewallPorts(protocol: 'TCP' | 'UDP') {
  const values = portFields.filter((f) => f.protocol === protocol && f.key !== 'web_server_port')
    .map((f) => ports.value[f.key]).filter(Boolean)
  return [...new Set(values)].join('、')
}

const breakdown = computed(() => {
  if (!reachable.value) return []
  const counts = info.value?.proxyTypeCount ?? {}
  return proxyTypes.map((type) => ({
    ...proxyTypeMeta(type),
    count: counts[type] ?? proxies.value.filter((p) => p.type === type && p.status === 'online').length,
  }))
})

async function loadProxies(seq: number) {
  try {
    const { proxies: rows, ...admin } = await frpsApi.proxies()
    if (seq !== refreshSeq || !status.value) return
    status.value = { ...status.value, ...admin, server_info: admin.server_info ?? status.value.server_info }
    proxies.value = admin.pending_restart ? [] : rows ?? []
    proxyError.value = false
  } catch {
    if (seq === refreshSeq) proxyError.value = true
  }
}

async function loadLinks(seq: number) {
  try {
    const result = await frpsApi.links()
    if (seq !== refreshSeq) return
    links.value = result.links ?? []
    linksError.value = false
    if (links.value.some((link) => link.site_exists !== false && !link.site_name) && !sites.value.length && !sitesBusy.value) void loadSites()
  } catch {
    if (seq === refreshSeq) linksError.value = true
  }
}

async function refresh(withLinks = true) {
  const seq = ++refreshSeq
  loading.value = true
  try {
    const current = await frpsApi.status()
    if (seq !== refreshSeq) return
    status.value = current
    statusError.value = false
    const queryAdmin = current.running && !current.pending_restart && current.web_server_enabled !== false
    if (!queryAdmin) {
      proxies.value = []
      proxyError.value = false
    }
    if (!current.installed) {
      links.value = []
      resetConfig()
      tab.value = 'proxies'
      return
    }
    await Promise.all([queryAdmin && loadProxies(seq), withLinks && loadLinks(seq)])
  } catch {
    if (seq === refreshSeq) statusError.value = true
  } finally {
    if (seq === refreshSeq) loading.value = false
  }
}

watch([autoRefresh, tab, () => status.value?.installed], ([active, page, installed]) => {
  window.clearInterval(interval)
  if (active && installed && page === 'proxies') {
    interval = window.setInterval(() => {
      if (!document.hidden && !loading.value && !pending.value) void refresh(false)
    }, 10_000)
  }
})

async function mutate(key: string, failure: string, run: () => Promise<void>) {
  if (pending.value) return
  busy.value = key
  try {
    await run()
  } catch {
    if (!disposed) message.error(failure)
  } finally {
    busy.value = ''
  }
}

const actionLabels = {
  start: '启动', stop: '停止', restart: '重启', verify: '校验配置', enable: '启用开机自启', disable: '关闭开机自启',
}
function act(action: FrpsAction) {
  void mutate(action, actionLabels[action] + '失败，请检查服务状态和配置文件', async () => {
    await frpsApi.action(action)
    if (disposed) return
    message.success(action === 'verify' ? '配置校验通过' : actionLabels[action] + '成功')
    await refresh()
  })
}

const releases = shallowRef<FrpsReleases>()
const releasesBusy = ref(false)
const releasesError = ref(false)
const latest = computed(() => releases.value?.latest ?? '')
const newer = computed(() => hasNewerVersion(version.value, latest.value))
const arch = computed(() => status.value?.arch || releases.value?.current_arch || '—')
const releaseOptions = computed(() => (releases.value?.releases ?? []).map((release) => {
  const disabled = (arch.value === 'amd64' && !release.has_amd64) || (arch.value === 'arm64' && !release.has_arm64)
  return {
    value: (release.version || release.tag).replace(/^v/, ''),
    label: [release.tag || versionLabel(release.version), release.published_at?.slice(0, 10),
      disabled ? '不支持当前架构' : ''].filter(Boolean).join(' · '),
    disabled,
  }
}))
const installer = reactive({
  show: false, mode: 'install' as 'install' | 'update', version: null as string | null, mirror: '',
  manual: false, customVersion: '',
  bind_port: 7000, vhost_http_port: 8080, vhost_https_port: 8443, web_server_port: 7500, sub_domain_host: '',
})
const versionError = computed(() => {
  if (!installer.manual) return ''
  if (!/^v?[0-9]+\.[0-9]+\.[0-9]+$/.test(installer.customVersion)) return '版本号须为 vX.Y.Z 或 X.Y.Z 格式'
  const version = installer.customVersion.replace(/^v/, '')
  return releaseOptions.value.some((r) => r.value === version && r.disabled) ? '该版本不支持当前架构' : ''
})
const mirrorError = computed(() => validateMirrorUrl(installer.mirror))
const installFields = portFields.filter((f) => f.protocol === 'TCP')
const installWarnings = computed(() => portConflictCheck(installer))
const installWebWarnings = computed(() => webGatewayPortWarnings(installer, webServer.value))
const uninstall = ref({ show: false, purge: false })

function selectLatest() {
  const choices = releaseOptions.value.filter((r) => !r.disabled)
  installer.version = (choices.find((r) => r.value === latest.value.replace(/^v/, '')) ?? choices[0])?.value ?? null
}

async function loadReleases() {
  if (releasesBusy.value) return
  releasesBusy.value = true
  try {
    releases.value = await frpsApi.releases()
    releasesError.value = !releases.value.releases?.length
    if (installer.show && !installer.version) selectLatest()
  } catch {
    releasesError.value = true
  } finally {
    releasesBusy.value = false
  }
}

function openInstaller(mode: 'install' | 'update') {
  installer.mode = mode
  installer.manual = false
  installer.customVersion = ''
  installer.mirror = ''
  installer.show = true
  selectLatest()
  if (!releases.value || releasesError.value) void loadReleases()
}

function validUrl(value: string) {
  if (!/^https?:\/\/[^\s/@?#]+(?:[/?#]|$)/i.test(value)) return false
  try {
    const url = new URL(value)
    return !url.username && !url.password
  } catch {
    return false
  }
}

function submitPackage(mode: 'install' | 'update' | 'uninstall') {
  if (mode !== 'uninstall' && (versionError.value || mirrorError.value)) {
    message.warning(versionError.value || mirrorError.value)
    return
  }
  if (mode === 'install' && (!installer.bind_port || !installer.web_server_port
    || installWarnings.value.length || installFields.some(({ key }) => installer[key] == null))) {
    message.warning('请补全端口设置并解决冲突')
    return
  }
  const options = {
    version: installer.manual ? installer.customVersion : installer.version || undefined,
    mirror: installer.mirror || undefined,
  }
  void mutate(mode, '提交任务失败，请检查版本和服务状态后重试', async () => {
    const { task } = mode === 'uninstall' ? await frpsApi.uninstall({ purge_config: uninstall.value.purge })
      : mode === 'update' ? await frpsApi.update(options)
      : await frpsApi.install({
        ...options, bind_port: installer.bind_port, vhost_http_port: installer.vhost_http_port,
        vhost_https_port: installer.vhost_https_port, web_server_port: installer.web_server_port,
        sub_domain_host: installer.sub_domain_host.trim() || undefined,
      })
    if (disposed) return
    installer.show = false
    uninstall.value.show = false
    taskId.value = String(task.id)
    // 任务中心会插入并展开新任务，同时调用 refresh(true, true) 立即刷新。
    tasksStore.openTaskCenter(task)
  })
}

function taskPhase(task?: TaskItem) {
  if (!task || (!task.state && task.status == null)) return 'unknown'
  return isTaskActive(task) ? 'active' : 'finished'
}

async function finishTask(id: string) {
  if (disposed || taskId.value !== id) return
  taskId.value = ''
  await refresh()
  if (!disposed && status.value?.installed && !dirty.value) {
    resetConfig()
    if (tab.value === 'config') void loadConfig()
  }
}

const listedTaskPhase = computed(() => taskPhase(tasksStore.items.find((t) => String(t.id) === taskId.value)))
watch([taskId, listedTaskPhase], ([id, phase], _, onCleanup) => {
  if (!id || phase === 'active') return
  if (phase === 'finished') {
    void finishTask(id)
    return
  }

  // 任务可能已移出任务中心列表。仅在列表缺失时轮询详情，避免与任务中心重复请求。
  let stopped = false
  let timer: number | undefined
  onCleanup(() => {
    stopped = true
    window.clearTimeout(timer)
  })
  async function pollDetail() {
    let finished = false
    try {
      finished = taskPhase(await api.task(id)) === 'finished'
    } catch (error) {
      finished = error instanceof ApiError && error.status === 404
    }
    if (stopped) return
    if (finished) void finishTask(id)
    else timer = window.setTimeout(pollDetail, 3000)
  }
  void pollDetail()
})

const config = ref<FrpsConfig>()
const rawToml = ref('')
const configMode = ref<'form' | 'raw'>('form')
const configBusy = ref(false)
const configError = ref(false)
const restart = ref(false)
const logOptions = ['trace', 'debug', 'info', 'warn', 'error'].map((value) => ({ label: value, value }))
const configWarnings = computed(() => config.value ? portConflictCheck(config.value) : [])
const configWebWarnings = computed(() => config.value ? webGatewayPortWarnings(config.value, webServer.value) : [])
const originalForm = ref('')
const originalToml = ref('')
const dirty = computed(() => configMode.value === 'form'
  ? !!config.value && JSON.stringify(config.value) !== originalForm.value
  : rawToml.value !== originalToml.value)
const masked = ref('')
const secret = ref('')
const secretBusy = ref<'show' | 'copy' | ''>('')
let configSeq = 0
let secretSeq = 0
let secretTimer: number | undefined

function clearSecret() {
  ++secretSeq
  window.clearTimeout(secretTimer)
  secret.value = ''
  secretBusy.value = ''
}

function resetConfig() {
  ++configSeq
  config.value = undefined
  originalForm.value = originalToml.value = rawToml.value = masked.value = ''
  configBusy.value = configError.value = false
  clearSecret()
}

async function loadConfig() {
  clearSecret()
  const seq = ++configSeq
  configBusy.value = true
  configError.value = false
  try {
    const result = await frpsApi.config()
    if (seq !== configSeq) return
    config.value = result.config
    originalForm.value = JSON.stringify(result.config)
    originalToml.value = rawToml.value = result.raw_toml
    masked.value = result.config.client_secret_masked || result.config.secret_masked
      || summary.value?.client_secret_masked || summary.value?.secret_masked || ''
  } catch {
    if (seq === configSeq) configError.value = true
  } finally {
    if (seq === configSeq) configBusy.value = false
  }
}

watch(tab, (value) => {
  clearSecret()
  if (value === 'config' && !config.value && !configBusy.value) void loadConfig()
  if (value === 'links' && !loading.value) void refresh()
})

// 两个向导都会修改磁盘上的配置。保留用户的草稿，成功后再失效旧表单。
function readyForSetup() {
  if (dirty.value) {
    message.warning('请先在「配置与安全」保存或重新加载未提交的修改')
    return false
  }
  return !pending.value && !configBusy.value && !statusError.value
}

async function refreshAfterSetup() {
  resetConfig()
  await Promise.all([refresh(), tab.value === 'config' && loadConfig()])
}

const adminSetup = reactive({ show: false, port: 7500 as number | null, user: '', restart: false })
const adminPortError = computed(() => {
  const port = adminSetup.port
  if (!port || !Number.isInteger(port) || port < 1 || port > 65535) return '请输入 1 至 65535 的整数'
  if (status.value?.listening_ports?.includes(port)) return `FRPS 已在监听 ${port}，请换一个端口`
  if ((port === 80 && webServer.value?.owns_http_80) || (port === 443 && webServer.value?.owns_https_443)) {
    return '端口已由 Web 服务占用，请换一个端口'
  }
  return portConflictCheck({ ...ports.value, web_server_port: port })[0] || ''
})

function openAdminSetup() {
  if (!readyForSetup() || !canEnableAdmin.value) return
  Object.assign(adminSetup, {
    show: true, port: ports.value.web_server_port || 7500, user: summary.value?.web_server_user || 'admin', restart: false,
  })
}

function enableAdminApi() {
  const port = adminSetup.port
  const user = adminSetup.user.trim()
  if (!readyForSetup() || !canEnableAdmin.value || !port || adminPortError.value || !user) return
  void mutate('admin', '开启管理 API 失败，请检查配置文件和管理端口', async () => {
    const result = await frpsApi.enableAdminApi({ port, user, restart: adminSetup.restart })
    if (disposed) return
    if (result.saved === false || result.rolled_back) {
      message.error(formatSaveConfigMessage(result))
      await refresh()
      return
    }
    adminSetup.show = false
    if (result.restart_error) message.warning(formatSaveConfigMessage(result))
    else message.success(`本地管理 API 已保存至 127.0.0.1:${result.web_port || port}，${result.restarted ? 'FRPS 已重启' : '重启 FRPS 后生效'}`)
    await refreshAfterSetup()
  })
}

function splitDomains(input: string) {
  return [...new Set(input.split(/[\s,，、]+/).filter(Boolean))]
}

const gateway = reactive({
  show: false, mode: 'both' as 'both' | 'https', siteName: '', domains: '',
  http: null as number | null, https: null as number | null, configure: true, restart: false,
})
const gatewayProtocol = computed(() => gateway.mode === 'https' ? 'https' : 'http')
const gatewayDefault = computed(() => gatewayPort(gatewayProtocol.value, ports.value, webServer.value))
const gatewayTargetPort = computed(() => gateway[gatewayProtocol.value] ?? gatewayDefault.value)
// 80 / 443 共用 HTTP 上游时，不写入或关闭另一个 HTTPS 端口。
const gatewayTarget = computed<FrpsPortConfig>(() => gateway.mode === 'https'
  ? { vhost_https_port: gatewayTargetPort.value }
  : { vhost_http_port: gatewayTargetPort.value })
const gatewayPortError = computed(() => {
  const target = gatewayTarget.value
  const warning = webGatewayPortWarnings(target, webServer.value)[0]
  if (warning) return warning
  if (!gatewayTargetPort.value) return '请选择有效的 FRPS 端口'
  if (gatewayTargetPort.value !== ports.value[`vhost_${gatewayProtocol.value}_port`]
    && status.value?.listening_ports?.includes(gatewayTargetPort.value)) return 'FRPS 已在监听该端口，请检查端口用途'
  return portConflictCheck({ ...ports.value, ...target })[0] || ''
})
const gatewayDomains = computed(() => splitDomains(gateway.domains.toLowerCase()))
const domainError = computed(() => gatewayDomains.value.some((name) =>
  !/^(\*\.)?[^\s*:/?#@]+$/.test(name) || name.split('.').some((part) => !part))
  ? '请填写域名或泛域名，去掉协议、端口和路径' : '')
const gatewayAvailable = computed(() => status.value?.installed && webServer.value?.installed && webServer.value.running)

function openGateway() {
  if (!readyForSetup() || !gatewayAvailable.value) return
  Object.assign(gateway, {
    show: true, mode: 'both', siteName: '', domains: '', configure: true, restart: false,
    http: gatewayPort('http', ports.value, webServer.value), https: gatewayPort('https', ports.value, webServer.value),
  })
}

function setupGateway() {
  if (!readyForSetup() || !gatewayAvailable.value || gatewayPortError.value || domainError.value || !gatewayDomains.value.length) return
  void mutate('gateway', '反代入口配置失败，请检查站点名称、域名和 FRPS 端口', async () => {
    const result = await frpsApi.setupGateway({
      site_name: gateway.siteName.trim() || undefined, domains: gatewayDomains.value,
      mode: gateway.mode, ...gatewayTarget.value, configure_frps_ports: gateway.configure,
      restart_frps: gateway.configure && gateway.restart, websocket: true,
    })
    if (disposed) return
    gateway.show = false
    if (result.restart_error) message.warning('反代入口已创建，FRPS 重启失败，请检查配置并手动重启')
    else if (result.frps_updated && !result.frps_restarted) message.warning('反代入口已创建，FRPS 端口修改将在重启后生效')
    else message.success(`反代入口已创建，目标为 ${result.target_url}`)
    await refreshAfterSetup()
  })
}

function saveConfig() {
  const form = config.value
  if (!form || configBusy.value || configError.value) return
  if (configMode.value === 'form') {
    if (configWarnings.value.length || portFields.some(({ key }) => form[key] == null)
      || !form.bind_port || !form.web_server_port || !form.web_server_user?.trim()
      || !Number.isInteger(form.log_max_days) || form.log_max_days < 1 || form.log_max_days > 365) {
      message.warning('请检查端口、管理用户名和日志保留天数')
      return
    }
  } else if (!rawToml.value.trim()) {
    message.warning('TOML 配置不能为空')
    return
  }
  void mutate('save', '保存失败，请检查配置格式、端口和保留标记', async () => {
    const result = await frpsApi.saveConfig(configMode.value === 'raw'
      ? { mode: 'raw', raw_toml: rawToml.value, restart: restart.value }
      : { mode: 'form', config: { ...form }, restart: restart.value })
    if (disposed) return
    const feedback = formatSaveConfigMessage(result)
    if (result.saved === false || result.rolled_back) {
      message.error(feedback)
      // 保留未生效的编辑内容，便于修正后重新提交。
      await refresh()
      return
    }
    if (result.restart_error) message.warning(feedback)
    else message.success(feedback)
    await Promise.all([refresh(), loadConfig()])
  })
}

function rotateSecret() {
  clearSecret()
  void mutate('rotate', '轮换密钥失败，请检查配置文件后重试', async () => {
    const result = await frpsApi.rotateSecret(restart.value)
    if (disposed) return
    if (result.restart_error) {
      message.warning(`密钥已轮换，但重启失败（${result.restart_error}），请检查服务状态并同步更新所有客户端`)
    } else if (result.restarted === true) {
      message.success('密钥已轮换并重启生效，请同步更新所有客户端')
    } else if (result.restarted === false) {
      message.success('密钥已轮换（当前未重启，服务运行中时请重启生效），请同步更新所有客户端')
    } else {
      message.success('密钥已轮换，请检查服务重启状态并同步更新所有客户端')
    }
    await Promise.all([refresh(), loadConfig()])
    masked.value = result.secret_masked
  })
}

async function revealSecret(mode: 'show' | 'copy') {
  if (secretBusy.value || pending.value) return
  if (mode === 'copy' && !navigator.clipboard?.writeText) {
    message.warning('当前页面无法写入剪贴板，请使用 HTTPS 或点击显示后手动复制')
    return
  }
  const seq = ++secretSeq
  secretBusy.value = mode
  try {
    const value = secret.value || (await frpsApi.revealSecret()).client_secret
    if (seq !== secretSeq) return
    if (!value || value === '__KEEP__') {
      message.warning('当前没有可用的客户端密钥')
    } else if (mode === 'copy') {
      await navigator.clipboard.writeText(value)
      if (seq === secretSeq) message.success('已复制客户端密钥')
    } else {
      secret.value = value
      secretTimer = window.setTimeout(clearSecret, 30_000)
    }
  } catch {
    if (seq === secretSeq) message.error(mode === 'copy' ? '复制失败，请检查剪贴板权限' : '读取密钥失败，请稍后重试')
  } finally {
    if (seq === secretSeq) secretBusy.value = ''
  }
}

const query = ref('')
const typeFilter = ref('all')
const statusFilter = ref('all')
const typeOptions = [
  { label: '全部协议', value: 'all' },
  ...proxyTypes.map((value) => ({ value, label: proxyTypeMeta(value).label })),
]
const statusOptions = [
  { label: '全部状态', value: 'all' }, { label: '在线', value: 'online' }, { label: '离线', value: 'offline' },
]
const filtered = computed(() => filterProxies(proxies.value, query.value, typeFilter.value, statusFilter.value))

function domainsFor(p: FrpsProxy) {
  const domains = proxyDomains(p)
  const suggestion = suggestProxyDomain(p, subDomainHost.value)
  return domains.length ? domains : suggestion ? [suggestion] : []
}

const binding = reactive({
  show: false, mode: 'create' as 'create' | 'link' | 'sync', name: '', type: '', siteName: '',
  domains: '', target: '', remark: '', siteId: null as number | null,
  syncTarget: false, forceHttps: false, websocket: true, sendHost: true,
})
const sites = shallowRef<FrpsSite[]>([])
const sitesBusy = ref(false)
const sitesError = ref(false)
const siteOptions = computed(() => sites.value.map((s) => ({
  value: s.id, label: [s.name, s.domains?.join('、'), s.enabled ? '' : '已停用'].filter(Boolean).join(' · '),
})))
const selectedSite = computed(() => sites.value.find((s) => s.id === binding.siteId))
const siteNames = computed(() => new Map(sites.value.map((s) => [s.id, s.name])))
const linkedName = (site: { site_id: number; site_name?: string }) =>
  site.site_name || siteNames.value.get(site.site_id) || '#' + site.site_id
const bindingTitles = { create: '一键反代', link: '关联站点', sync: '同步目标' }
let sitesSeq = 0

async function loadSites() {
  const seq = ++sitesSeq
  sitesBusy.value = true
  sitesError.value = false
  try {
    const result = await frpsApi.sites()
    if (seq === sitesSeq) sites.value = (result.sites ?? []).filter((s) => s.type === 'proxy')
  } catch {
    if (seq === sitesSeq) sitesError.value = true
  } finally {
    if (seq === sitesSeq) sitesBusy.value = false
  }
}

function openBinding(proxy: FrpsProxy, mode: 'create' | 'link') {
  Object.assign(binding, {
    show: true, mode, type: proxy.type, name: proxy.name, siteName: sanitizeSiteName(proxy.name),
    domains: domainsFor(proxy).join('\n'), target: suggestProxyTarget(proxy, ports.value), remark: '',
    siteId: null, syncTarget: false, forceHttps: false, websocket: true, sendHost: true,
  })
  if (mode === 'link') void loadSites()
}

function openSync(link: FrpsLink) {
  const proxy = proxies.value.find((p) => p.name === link.proxy_name && p.type === link.proxy_type)
  Object.assign(binding, {
    show: true, mode: 'sync', name: link.proxy_name, type: link.proxy_type, siteName: linkedName(link),
    siteId: link.site_id, syncTarget: true, remark: link.remark || '',
    target: (proxy && suggestProxyTarget(proxy, ports.value)) || link.suggested_target || link.target_url || '',
  })
}

function saveBinding() {
  const create = binding.mode === 'create'
  const target = binding.target.trim()
  const domains = splitDomains(binding.domains)
  if (create && (!binding.siteName.trim() || !domains.length)) {
    message.warning('请填写站点名称和至少一个域名')
    return
  }
  if (!create && !binding.siteId) {
    message.warning('请选择反向代理站点')
    return
  }
  if ((create || binding.syncTarget) && !validUrl(target)) {
    message.warning('目标地址需包含 http:// 或 https:// 及有效主机名')
    return
  }
  const common = { proxy_name: binding.name, proxy_type: binding.type, remark: binding.remark.trim() }
  void mutate('binding', '保存失败，请检查站点、域名和目标地址', async () => {
    if (create) {
      await frpsApi.createReverseProxy({
        ...common, site_name: binding.siteName.trim(), domains, target_url: target,
        force_https: binding.forceHttps, websocket: binding.websocket, send_host: binding.sendHost,
      })
    } else {
      await frpsApi.link({
        ...common, site_id: binding.siteId!, sync_target: binding.syncTarget,
        target_url: binding.syncTarget ? target : undefined,
      })
    }
    if (disposed) return
    binding.show = false
    message.success(create ? '已创建并关联反向代理站点' : binding.syncTarget ? '已同步站点目标地址' : '已关联站点')
    await refresh()
  })
}

function unlink(link: FrpsLink) {
  return mutate('unlink', '解除关联失败，请刷新后重试', async () => {
    const result = await frpsApi.unlink(link.id)
    if (disposed) return
    if (!result.ok) message.error('解除关联失败，请刷新后重试')
    else message.success(link.site_exists === false ? '已清理失效关联' : '已解除关联，站点配置保持不变')
    await refresh()
  })
}

const trafficOpen = ref(false)
const trafficName = ref('')
const trafficBusy = ref(false)
const trafficError = ref(false)
const traffic = shallowRef(buildTrafficOption([], []))
const chartEl = ref<HTMLDivElement>()
let chart: import('echarts/core').ECharts | undefined
let observer: ResizeObserver | undefined
let trafficSeq = 0

function disposeChart() {
  observer?.disconnect()
  observer = undefined
  chart?.dispose()
  chart = undefined
}

function closeTraffic() {
  ++trafficSeq
  trafficOpen.value = false
  disposeChart()
}

async function openTraffic(name: string) {
  const seq = ++trafficSeq
  disposeChart()
  trafficBusy.value = true
  trafficError.value = false
  trafficOpen.value = true
  trafficName.value = name
  traffic.value = buildTrafficOption([], [])
  try {
    const result = await frpsApi.traffic(name)
    if (seq === trafficSeq) traffic.value = buildTrafficOption(result.traffic_in ?? [], result.traffic_out ?? [], name)
  } catch {
    if (seq === trafficSeq) trafficError.value = true
  } finally {
    if (seq === trafficSeq) trafficBusy.value = false
  }
}

watch([chartEl, () => theme.isDark, traffic], async ([el, dark, data], _, onCleanup) => {
  if (!el || !trafficOpen.value || !data.labels.length) return
  let cancelled = false
  onCleanup(() => {
    cancelled = true
    disposeChart()
  })
  try {
    const [echarts, { BarChart }, { GridComponent, TooltipComponent, LegendComponent }, { CanvasRenderer }] =
      await Promise.all([import('echarts/core'), import('echarts/charts'), import('echarts/components'), import('echarts/renderers')])
    if (cancelled || disposed || !trafficOpen.value || el !== chartEl.value) return
    echarts.use([BarChart, GridComponent, TooltipComponent, LegendComponent, CanvasRenderer])
    chart = echarts.init(el)
    const textColor = dark ? '#94a3b8' : '#64748b'
    const split = dark ? 'rgba(148,163,184,0.14)' : 'rgba(100,116,139,0.14)'
    chart.setOption({
      animation: false,
      color: ['#10b981', '#3b82f6'],
      grid: { left: 8, right: 8, top: 50, bottom: 8, containLabel: true },
      legend: { top: 4, right: 8, itemWidth: 12, itemHeight: 8, textStyle: { color: textColor } },
      tooltip: {
        trigger: 'axis', renderMode: 'richText', valueFormatter: (v: number) => formatBytes(v),
        backgroundColor: dark ? '#171b24' : '#fff', borderColor: dark ? '#2a3140' : '#e4e8ef',
        textStyle: { color: dark ? '#e2e8f0' : '#1e293b', fontSize: 12 },
      },
      xAxis: { type: 'category', data: data.labels, axisLabel: { color: textColor }, axisTick: { show: false },
        axisLine: { lineStyle: { color: split } } },
      yAxis: { type: 'value', min: 0, axisLabel: { color: textColor, formatter: formatBytes },
        splitLine: { lineStyle: { color: split, type: 'dashed' } } },
      series: [
        { name: '入站', type: 'bar', data: data.inData, barMaxWidth: 28, itemStyle: { borderRadius: [4, 4, 0, 0] } },
        { name: '出站', type: 'bar', data: data.outData, barMaxWidth: 28, itemStyle: { borderRadius: [4, 4, 0, 0] } },
      ],
    })
    observer = new ResizeObserver(() => chart?.resize())
    observer.observe(el)
  } catch {
    if (!cancelled && !disposed && trafficOpen.value) trafficError.value = true
  }
}, { flush: 'post' })

function tag(meta: ReturnType<typeof proxyTypeMeta>) {
  return h(NTag, { size: 'small', type: meta.tagType, bordered: false }, () => meta.label)
}

function actionButton(label: string, click?: () => void, type: 'primary' | 'error' | 'default' = 'primary') {
  return h(NButton, { text: true, size: 'small', type, disabled: pending.value || !click, onClick: click }, () => label)
}

function siteLink(name: string, badge = false) {
  return h(RouterLink, { to: '/sites', class: 'ws-link' }, () => badge
    ? h(NTag, { size: 'small', type: 'info', bordered: false }, () => name) : name)
}

const proxyKey = (p: FrpsProxy) => p.type + ':' + p.name
const proxyColumns = computed<DataTableColumns<FrpsProxy>>(() => [
  { title: '代理名称', key: 'name', width: 162, ellipsis: { tooltip: true } },
  { title: '类型', key: 'type', width: 94, render: (p) => tag(proxyTypeMeta(p.type)) },
  { title: '状态', key: 'status', width: 80, render: (p) => tag(proxyStatusMeta(p.status)) },
  { title: '监听 / 域名', key: 'address', minWidth: 176, ellipsis: { tooltip: true },
    render: (p) => domainsFor(p).join('、') || proxyRemotePort(p) || '—' },
  { title: '当前连接', key: 'cur_conns', align: 'right', width: 94, render: (p) => p.cur_conns ?? p.curConns ?? '—' },
  { title: '今日入站', key: 'today_traffic_in', align: 'right', width: 116, render: (p) => bytesLabel(p.today_traffic_in ?? p.todayTrafficIn) },
  { title: '今日出站', key: 'today_traffic_out', align: 'right', width: 116, render: (p) => bytesLabel(p.today_traffic_out ?? p.todayTrafficOut) },
  { title: '客户端版本', key: 'client_version', width: 110, render: (p) => p.client_version || p.clientVersion || '—' },
  { title: '关联反代', key: 'linked_sites', width: 166, render: (p) => p.linked_sites?.length
    ? h(NSpace, { size: 4 }, () => p.linked_sites?.map((s) => siteLink('site_id' in s ? linkedName(s) : s.name, true))) : '—' },
  { title: '操作', key: 'actions', width: 204, fixed: compact.value ? undefined : 'right', render: (p) => h(NSpace, { size: 12 }, () => [
    actionButton('一键反代', () => openBinding(p, 'create')),
    actionButton('关联站点', () => openBinding(p, 'link')),
    actionButton('流量', () => void openTraffic(p.name), 'default'),
  ]) },
])

const linkColumns = computed<DataTableColumns<FrpsLink>>(() => [
  { title: '代理名称', key: 'proxy_name', width: 150, ellipsis: { tooltip: true } },
  { title: '类型', key: 'proxy_type', width: 95, render: (row) => tag(proxyTypeMeta(row.proxy_type)) },
  { title: '目标地址', key: 'target_url', minWidth: 194, ellipsis: { tooltip: true },
    render: (row) => row.target_url || row.suggested_target || '—' },
  { title: '域名提示', key: 'domain_hint', width: 166, ellipsis: { tooltip: true },
    render: (row) => row.domain_hint || row.suggested_domain || row.site_domains?.join('、') || '—' },
  { title: '关联站点', key: 'site_name', width: 150, render: (row) => row.site_exists === false
    ? h(NSpace, { size: 4 }, () => [tag({ label: '站点已删除', tagType: 'error' }), '#' + row.site_id])
    : siteLink(linkedName(row)) },
  { title: '备注', key: 'remark', width: 145, ellipsis: { tooltip: true }, render: (row) => row.remark || '—' },
  { title: '更新时间', key: 'updated_at', width: 166, render: (row) => formatTime(row.updated_at) },
  { title: '操作', key: 'actions', width: 222, fixed: compact.value ? undefined : 'right', render: (row) => h(NSpace, { size: 12 }, () => [
    row.site_exists === false ? actionButton('前往站点') : siteLink('前往站点'),
    actionButton('同步目标', row.site_exists === false ? undefined : () => openSync(row)),
    h(NPopconfirm, { onPositiveClick: () => unlink(row) }, {
      trigger: () => h(NButton, { text: true, type: 'error', size: 'small', disabled: pending.value }, () => '解除关联'),
      default: () => row.site_exists === false ? '确认清理已删除站点的关联记录？' : '确认解除关联？站点和代理都会保留。',
    }),
  ]) },
])

function updateLayout() {
  compact.value = smallScreen.matches
}

onMounted(() => {
  smallScreen = window.matchMedia('(max-width: 700px)')
  updateLayout()
  smallScreen.addEventListener('change', updateLayout)
  void refresh()
  void loadReleases()
  document.addEventListener('visibilitychange', hideSecretOnLeave)
})

function hideSecretOnLeave() {
  if (document.hidden) clearSecret()
}

onBeforeUnmount(() => {
  disposed = true
  ++refreshSeq
  ++sitesSeq
  window.clearInterval(interval)
  smallScreen?.removeEventListener('change', updateLayout)
  document.removeEventListener('visibilitychange', hideSecretOnLeave)
  resetConfig()
  closeTraffic()
})
</script>

<template>
  <div class="ws-page frps">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">frps 管理</h1>
        <div class="ws-muted subtitle">管理内网穿透服务、客户端连接和反向代理站点。</div>
      </div>
      <n-button secondary :loading="loading" @click="refresh()">
        <template #icon><RefreshCw :size="15" /></template>
        刷新
      </n-button>
    </div>

    <n-alert v-if="statusError" type="error">
      无法读取 frps 服务状态。{{ status ? '下方保留上次读取的数据。' : '请稍后重试。' }}
      <n-button text type="primary" @click="refresh()">重新读取</n-button>
    </n-alert>
    <div v-if="!status && loading" class="waiting"><n-spin /></div>
    <template v-if="status">
      <n-card size="small" class="hero">
        <div class="split">
          <div class="identity">
            <span class="service-icon"><Network :size="23" /></span>
            <div>
              <n-space align="center" :size="8">
                <strong class="service">frps</strong>
                <n-tag size="small" :bordered="false" :type="!status.installed ? 'default' : status.running ? 'success' : 'warning'">
                  {{ !status.installed ? '未安装' : status.running ? '运行中' : '已停止' }}
                </n-tag>
                <n-tag v-if="status.installed && status.managed != null" size="small" :type="status.managed ? 'success' : 'info'">
                  {{ status.managed ? '面板托管' : '外部托管' }}
                </n-tag>
                <span v-if="status.installed" class="ws-mono">{{ versionLabel(version) }}</span>
                <n-tag size="small">{{ arch }}</n-tag>
                <n-tag v-if="status.installed && newer" size="small" type="info">可更新至 {{ versionLabel(latest) }}</n-tag>
                <span v-else-if="latest" class="ws-muted">最新 {{ versionLabel(latest) }}</span>
              </n-space>
              <n-space v-if="status.installed" align="center" :size="8" class="subtitle ws-muted">
                <span class="ws-mono path">{{ status.unit_name || '服务单元未知' }}</span>
                <span v-if="status.discovery_source && !status.managed">{{ discoveryLabel }}</span>
                <span>开机自启</span>
                <n-switch size="small" :value="status.enabled" :disabled="pending"
                  :loading="busy === 'enable' || busy === 'disable'" @update:value="act($event ? 'enable' : 'disable')" />
              </n-space>
            </div>
          </div>
          <n-space v-if="status.installed" :size="8">
            <n-button type="primary" :disabled="pending" @click="openInstaller('update')">
              <template #icon><Download :size="15" /></template>一键更新
            </n-button>
            <n-button v-if="!status.running" type="success" secondary :disabled="pending" :loading="busy === 'start'" @click="act('start')">启动</n-button>
            <n-popconfirm v-else @positive-click="act('stop')">
              <template #trigger><n-button secondary :disabled="pending" :loading="busy === 'stop'">停止</n-button></template>
              停止服务将断开所有客户端连接，确认停止？
            </n-popconfirm>
            <n-popconfirm @positive-click="act('restart')">
              <template #trigger><n-button secondary :disabled="pending" :loading="busy === 'restart'">重启</n-button></template>
              重启会短暂中断现有连接，确认重启？
            </n-popconfirm>
            <n-button secondary :disabled="pending" :loading="busy === 'verify'" @click="act('verify')">校验配置</n-button>
            <n-button type="error" quaternary :disabled="pending" @click="uninstall = { show: true, purge: false }">卸载</n-button>
          </n-space>
          <n-button v-else type="primary" :disabled="pending" @click="openInstaller('install')">
            <template #icon><Download :size="16" /></template>一键安装
          </n-button>
        </div>
        <div v-if="status.installed" class="metrics">
          <div v-for="metric in metrics" :key="metric.label">
            <div class="metric-title"><component :is="metric.icon" :size="14" />{{ metric.label }}</div>
            <strong>{{ metric.value }}</strong>
          </div>
        </div>
        <div v-else class="onboarding">
          <strong>开始接入第一台客户端</strong>
          <p>建议使用 TCP 7000 接收客户端连接，HTTP 和 HTTPS 分别使用 8080、8443，避免占用站点的 80 和 443 端口。</p>
          <p>管理接口仅监听 127.0.0.1:7500。安装完成后，在「配置与安全」复制客户端密钥，填写到 frpc 配置中。</p>
        </div>
      </n-card>

      <n-alert v-if="taskId" type="info">
        正在处理 frps 任务，完成后将自动刷新服务状态。
        <n-button text type="primary" @click="tasksStore.openTaskCenter(taskId)">查看进度与日志</n-button>
      </n-alert>
      <n-alert v-if="status.installed && status.pending_restart" type="warning">
        配置已修改，重启 FRPS 后生效。
        <n-button text type="primary" :disabled="pending" :loading="busy === 'restart'" @click="act('restart')">立即重启</n-button>
      </n-alert>
      <n-alert v-if="canEnableAdmin" type="info" title="已检测到正在运行的 frps，本地管理 API 尚未开启">
        <div class="split">
          <div>
            <div>开启后即可查看代理、连接和流量。管理 API 仅监听 127.0.0.1，保留已有业务端口和其他配置。</div>
            <div class="subtitle">检测到的监听端口 <span class="ws-mono">{{ status.listening_ports?.join('、') || '暂未获取' }}</span></div>
          </div>
          <n-button type="primary" :disabled="pending || statusError || configBusy" @click="openAdminSetup">开启本地管理 API</n-button>
        </div>
      </n-alert>
      <n-alert v-else-if="status.installed && status.running && !status.pending_restart && !status.admin_reachable"
        type="warning" title="本机管理接口暂时不可达">
        客户端和流量数据可能无法读取。请检查管理接口是否监听 127.0.0.1、端口是否正确，以及管理账号与本机配置是否一致。
        <n-button text type="primary" @click="tab = 'config'">检查配置</n-button>
      </n-alert>
      <n-alert v-else-if="status.installed && !status.running && !status.pending_restart" type="info">
        服务已停止，启动后可查看实时代理和流量。已保存的站点关联仍可管理。
      </n-alert>

      <n-card v-if="status.installed && webServer?.installed" size="small">
        <div class="split">
          <div>
            <strong>OpenResty / Nginx 反向代理接入</strong>
            <div class="subtitle ws-mono">{{ formatGatewaySummary(ports, webServer) }}</div>
            <div v-if="!webServer.running" class="subtitle ws-muted">请先启动 Web 服务，再配置反代入口。</div>
          </div>
          <n-button secondary type="primary" :disabled="!gatewayAvailable || pending || statusError || configBusy" @click="openGateway">
            配置 HTTP/HTTPS 反代入口
          </n-button>
        </div>
      </n-card>

      <n-card v-if="status.installed" content-style="padding: 4px 14px 14px">
        <n-tabs v-model:value="tab" type="line" animated>
          <n-tab-pane name="proxies" tab="代理与连接">
            <div class="split toolbar">
              <div class="filters">
                <n-input v-model:value="query" clearable placeholder="搜索代理名称、域名或端口" />
                <n-select v-model:value="typeFilter" :options="typeOptions" />
                <n-select v-model:value="statusFilter" :options="statusOptions" />
              </div>
              <n-space align="center" :size="10">
                <span class="ws-muted">共 {{ filtered.length }} 条</span>
                <n-switch v-model:value="autoRefresh" size="small" />
                <span>自动刷新（10 秒）</span>
                <n-button secondary size="small" :loading="loading" @click="refresh()">
                  <template #icon><RefreshCw :size="14" /></template>刷新
                </n-button>
              </n-space>
            </div>
            <n-alert v-if="proxyError" type="warning" class="notice">代理列表刷新失败，请检查管理接口后重试。</n-alert>
            <n-data-table :columns="proxyColumns" :data="filtered" :loading="loading && !proxies.length" :row-key="proxyKey"
              :scroll-x="1320" :pagination="filtered.length > 15 ? { pageSize: 15 } : false" size="small" :bordered="false">
              <template #empty>
                <n-empty :description="status.pending_restart ? '重启 FRPS 后可查看代理' : !status.running ? '服务未启动'
                  : adminDisabled ? '开启本地管理 API 后可查看代理' : !reachable || proxyError ? '暂时无法读取代理'
                  : proxies.length ? '没有符合筛选条件的代理' : '暂无代理，等待 frpc 客户端接入'" />
              </template>
            </n-data-table>
          </n-tab-pane>

          <n-tab-pane name="links" :tab="'反向代理关联（' + (status.links_count ?? links.length) + '）'">
            <div class="split toolbar">
              <span class="ws-muted">代理端口变化后，可将新的目标地址同步到已关联的站点。</span>
              <n-button secondary size="small" :loading="loading" @click="refresh()">刷新关联</n-button>
            </div>
            <n-alert v-if="linksError" type="warning" class="notice">暂时无法读取站点关联，请刷新重试。</n-alert>
            <n-data-table :columns="linkColumns" :data="links" :loading="loading" :row-key="(row: FrpsLink) => row.id"
              :scroll-x="1300" :pagination="links.length > 15 ? { pageSize: 15 } : false" size="small" :bordered="false">
              <template #empty>
                <n-empty :description="linksError ? '未能加载关联' : '尚未关联站点，可在「代理与连接」中选择代理进行关联'" />
              </template>
            </n-data-table>
          </n-tab-pane>

          <n-tab-pane name="overview" tab="概览与端口">
            <n-descriptions label-placement="top" :column="2" bordered size="small">
              <n-descriptions-item label="客户端监听端口">{{ portLabel(ports.bind_port) }}</n-descriptions-item>
              <n-descriptions-item label="本机管理接口">{{ adminDisabled ? '未开启' : adminAddr + ':' + portLabel(ports.web_server_port) }}</n-descriptions-item>
              <n-descriptions-item label="HTTP 端口">{{ portLabel(ports.vhost_http_port) }}</n-descriptions-item>
              <n-descriptions-item label="HTTPS 端口">{{ portLabel(ports.vhost_https_port) }}</n-descriptions-item>
              <n-descriptions-item label="KCP 端口">{{ portLabel(ports.kcp_bind_port) }}</n-descriptions-item>
              <n-descriptions-item label="QUIC 端口">{{ portLabel(ports.quic_bind_port) }}</n-descriptions-item>
              <n-descriptions-item label="子域名根域">{{ subDomainHost || '未配置' }}</n-descriptions-item>
              <n-descriptions-item label="日志级别">{{ info?.logLevel || summary?.log_level || '—' }}</n-descriptions-item>
              <n-descriptions-item label="服务版本">{{ versionLabel(info?.version || version) }}</n-descriptions-item>
              <n-descriptions-item label="服务单元">{{ status.unit_name || '—' }}</n-descriptions-item>
              <n-descriptions-item label="程序路径"><span class="path">{{ status.bin_path || '—' }}</span></n-descriptions-item>
              <n-descriptions-item label="配置路径"><span class="path">{{ status.conf_path || '—' }}</span></n-descriptions-item>
              <n-descriptions-item label="发现来源">
                {{ discoveryLabel }}
                <span v-if="status.discovery_source && !discoveryLabel.includes(status.discovery_source)"
                  class="ws-muted ws-mono">{{ status.discovery_source }}</span>
              </n-descriptions-item>
              <n-descriptions-item label="检测到的监听端口">{{ status.listening_ports?.join('、') || '—' }}</n-descriptions-item>
            </n-descriptions>
            <h3>在线代理分布</h3>
            <div v-if="breakdown.length" class="protocols">
              <div v-for="item in breakdown" :key="item.label">
                <n-tag size="small" :type="item.tagType" :bordered="false">{{ item.label }}</n-tag>
                <strong>{{ item.count }}</strong>
              </div>
            </div>
            <n-empty v-else description="连接管理接口后显示各协议的代理数量" />
            <n-alert type="info" title="防火墙放行建议" class="firewall">
              <div v-if="firewallPorts('TCP')">按需放行 TCP {{ firewallPorts('TCP') }}。</div>
              <div v-if="firewallPorts('UDP')">使用 KCP 或 QUIC 时，放行 UDP {{ firewallPorts('UDP') }}。</div>
              TCP、UDP 代理还需按需放行各自的远程端口。管理接口应仅监听 127.0.0.1，请勿向公网开放管理端口。
            </n-alert>
          </n-tab-pane>

          <n-tab-pane name="config" tab="配置与安全">
            <n-spin :show="configBusy">
              <div class="split toolbar">
                <n-radio-group v-model:value="configMode" :disabled="dirty || configBusy || pending">
                  <n-radio-button value="form">表单配置</n-radio-button>
                  <n-radio-button value="raw">TOML 原文</n-radio-button>
                </n-radio-group>
                <n-popconfirm v-if="dirty" @positive-click="loadConfig">
                  <template #trigger><n-button secondary :disabled="pending">重新加载</n-button></template>
                  重新加载会丢弃当前未保存的修改，确认继续？
                </n-popconfirm>
                <n-button v-else secondary :disabled="pending || configBusy" @click="loadConfig">重新加载</n-button>
              </div>
              <n-alert v-if="configError" type="error" class="notice">读取配置失败，请检查配置文件后重新加载。</n-alert>
              <template v-if="config">
                <div v-if="dirty" class="ws-muted notice">有未保存的修改。保存或重新加载后可切换编辑模式。</div>
                <template v-if="configMode === 'form'">
                  <n-form label-placement="top" :disabled="pending || configBusy" class="form-grid config-fields">
                    <n-form-item v-for="field in portFields" :key="field.key" :label="field.label">
                      <n-input-number v-model:value="config[field.key]" :precision="0" :max="65535"
                        :min="field.key === 'bind_port' || field.key === 'web_server_port' ? 1 : 0" />
                    </n-form-item>
                    <n-form-item label="子域名根域">
                      <n-input v-model:value="config.sub_domain_host" placeholder="例如 example.com" clearable />
                    </n-form-item>
                    <n-form-item label="管理用户名">
                      <n-input v-model:value="config.web_server_user" placeholder="本机管理接口用户名" />
                    </n-form-item>
                    <n-form-item label="日志级别">
                      <n-select v-model:value="config.log_level" :options="logOptions" />
                    </n-form-item>
                    <n-form-item label="日志保留天数">
                      <n-input-number v-model:value="config.log_max_days" :precision="0" :min="1" :max="365" />
                    </n-form-item>
                    <n-form-item label="启用 Prometheus 指标">
                      <n-switch v-model:value="config.enable_prometheus" />
                    </n-form-item>
                  </n-form>
                  <div class="ws-muted">HTTP、HTTPS、KCP 和 QUIC 端口设为 0 可停用对应协议。管理接口仅供本机访问。</div>
                  <n-alert v-if="configWarnings.length || configWebWarnings.length" type="warning" class="firewall">
                    <div v-for="warning in [...configWarnings, ...configWebWarnings]" :key="warning">{{ warning }}</div>
                  </n-alert>
                </template>
                <template v-else>
                  <n-alert type="info" class="notice">
                    敏感字段以 <code>__KEEP__</code> 代替，保留此标记即可沿用原值。请保持管理接口监听 127.0.0.1。
                  </n-alert>
                  <CodeEditor v-model="rawToml" language="ini" :dark="theme.isDark" :read-only="pending || configBusy"
                    height="420px" @save="saveConfig" />
                </template>

                <div class="split config-actions">
                  <n-checkbox v-model:checked="restart" :disabled="pending">保存后自动重启</n-checkbox>
                  <n-button type="primary" :loading="busy === 'save'"
                    :disabled="pending || configError || configBusy || (configMode === 'form' && !!configWarnings.length)"
                    @click="saveConfig">校验并保存</n-button>
                </div>
                <div class="security">
                  <div>
                    <h3>客户端验证密钥</h3>
                    <span class="ws-mono">{{ masked || '••••••••' }}</span>
                    <div class="ws-muted subtitle">密钥用于 frpc 接入。轮换后请同步更新所有客户端。</div>
                  </div>
                  <n-space>
                    <n-button secondary :loading="secretBusy === 'show'" :disabled="!!secretBusy || pending" @click="revealSecret('show')">显示</n-button>
                    <n-button secondary :loading="secretBusy === 'copy'" :disabled="!!secretBusy || pending" @click="revealSecret('copy')">复制</n-button>
                    <n-popconfirm positive-text="确认轮换" @positive-click="rotateSecret">
                      <template #trigger>
                        <n-button type="warning" secondary :loading="busy === 'rotate'" :disabled="pending || dirty || !!secretBusy || configError">轮换密钥</n-button>
                      </template>
                      <div class="confirm-copy">旧密钥将在服务重启后失效。{{ restart ? '本次会立即重启并断开现有连接。' : '本次不会自动重启。' }}确认轮换？</div>
                    </n-popconfirm>
                  </n-space>
                </div>
              </template>
            </n-spin>
          </n-tab-pane>
        </n-tabs>
      </n-card>
    </template>

    <n-modal v-model:show="adminSetup.show" preset="card" class="frps-modal" title="开启本地管理 API"
      :mask-closable="!pending" :close-on-esc="!pending" :closable="!pending">
      <n-alert v-if="statusError || !canEnableAdmin" type="warning" class="notice">服务状态已变化，请关闭后刷新页面。</n-alert>
      <n-alert v-else type="info" class="notice">
        仅在本机监听 <code>127.0.0.1:{{ adminSetup.port || '端口' }}</code>，无需开放防火墙。保留现有业务端口和其他配置。
        <div v-if="status?.conf_path" class="path subtitle">配置文件 {{ status.conf_path }}</div>
      </n-alert>
      <n-form label-placement="top" :disabled="pending">
        <div class="form-grid">
          <n-form-item label="本地管理端口" :validation-status="adminPortError ? 'error' : undefined" :feedback="adminPortError || undefined">
            <n-input-number v-model:value="adminSetup.port" :min="1" :max="65535" :precision="0" />
          </n-form-item>
          <n-form-item label="管理用户名">
            <n-input v-model:value="adminSetup.user" placeholder="请输入管理用户名" />
          </n-form-item>
        </div>
        <n-checkbox v-model:checked="adminSetup.restart">保存后重启 FRPS</n-checkbox>
        <div class="subtitle ws-muted">{{ adminSetup.restart ? '重启将短暂中断现有连接。' : '本次仅保存配置，待下次重启后开始监控。' }}</div>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button :disabled="pending" @click="adminSetup.show = false">取消</n-button>
          <n-button type="primary" :loading="busy === 'admin'"
            :disabled="pending || statusError || !canEnableAdmin || !!adminPortError || !adminSetup.user.trim()" @click="enableAdminApi">
            {{ adminSetup.restart ? '开启并重启' : '保存配置' }}
          </n-button>
        </n-space>
      </template>
    </n-modal>

    <n-modal v-model:show="gateway.show" preset="card" class="frps-modal" title="配置 HTTP/HTTPS 反代入口"
      :mask-closable="!pending" :close-on-esc="!pending" :closable="!pending">
      <n-alert v-if="statusError || !gatewayAvailable" type="warning" class="notice">服务状态已变化，请关闭后刷新页面。</n-alert>
      <n-form label-placement="top" :disabled="pending">
        <n-radio-group v-model:value="gateway.mode" aria-label="入口模式">
          <n-radio-button value="both">HTTP 入口（推荐）</n-radio-button>
          <n-radio-button value="https">HTTPS 入口</n-radio-button>
        </n-radio-group>
        <div class="subtitle ws-muted notice">
          {{ gateway.mode === 'both' ? '由 OpenResty / Nginx 的 80 / 443 入口反代至 FRPS HTTP 端口。'
            : '由 OpenResty / Nginx 反代至 FRPS HTTPS 端口。' }}
        </div>
        <n-form-item label="域名（支持泛域名，多个域名用空格、逗号或换行分隔）"
          :validation-status="domainError ? 'error' : undefined" :feedback="domainError || undefined">
          <n-input v-model:value="gateway.domains" type="textarea" :autosize="{ minRows: 2, maxRows: 4 }"
            placeholder="app.example.com, *.example.com" />
        </n-form-item>
        <div class="form-grid">
          <n-form-item label="站点名称（可选）">
            <n-input v-model:value="gateway.siteName" placeholder="例如 frps-gateway" />
          </n-form-item>
          <n-form-item :label="'FRPS ' + gatewayProtocol.toUpperCase() + ' 端口（可选）'"
            :validation-status="gatewayPortError ? 'error' : undefined" :feedback="gatewayPortError || undefined">
            <n-input-number :key="gatewayProtocol" v-model:value="gateway[gatewayProtocol]" :min="1" :max="65535"
              :precision="0" :placeholder="'默认 ' + gatewayDefault" />
          </n-form-item>
        </div>
        <n-space vertical :size="8">
          <n-checkbox v-model:checked="gateway.configure" @update:checked="gateway.restart = false">自动写入并校验 FRPS 端口配置</n-checkbox>
          <n-checkbox v-model:checked="gateway.restart" :disabled="!gateway.configure || pending">保存后重启 FRPS</n-checkbox>
          <n-alert v-if="!gatewayPortError" type="info">
            反代目标 <code>{{ gatewayProtocol }}://127.0.0.1:{{ gatewayTargetPort }}</code>
            <div>{{ !gateway.configure ? '仅配置站点，请确认 FRPS 已监听目标端口。'
              : gateway.restart ? '重启将短暂中断现有连接。' : '如修改了 FRPS 端口，需手动重启后生效。' }}</div>
          </n-alert>
        </n-space>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button :disabled="pending" @click="gateway.show = false">取消</n-button>
          <n-button type="primary" :loading="busy === 'gateway'"
            :disabled="pending || statusError || !gatewayAvailable || !!gatewayPortError || !!domainError || !gatewayDomains.length"
            @click="setupGateway">配置反代入口</n-button>
        </n-space>
      </template>
    </n-modal>

    <n-modal v-model:show="installer.show" preset="card" class="frps-modal"
      :title="installer.mode === 'install' ? '安装 frps' : '更新 frps'" :mask-closable="!pending" :closable="!pending">
      <n-form label-placement="top" :disabled="pending">
        <n-form-item :label="'发行版本 · ' + arch" :validation-status="versionError ? 'error' : undefined"
          :feedback="versionError || undefined">
          <n-space vertical style="width: 100%">
            <n-checkbox v-model:checked="installer.manual">手动输入版本号</n-checkbox>
            <n-input v-if="installer.manual" v-model:value="installer.customVersion" placeholder="例如 v0.61.0 或 0.61.0" clearable />
            <n-select v-else v-model:value="installer.version" :options="releaseOptions" :loading="releasesBusy" filterable
              :placeholder="releasesBusy ? '正在获取版本…' : '使用最新版本'" />
          </n-space>
        </n-form-item>
        <n-alert v-if="releasesError" type="warning" class="notice">
          获取版本列表失败，可手动输入版本号，或由服务端选择最新版本。
          <n-button text type="primary" @click="loadReleases">重试</n-button>
        </n-alert>
        <n-alert v-else-if="!installer.manual && releaseOptions.length && !installer.version" type="warning" class="notice">
          暂无适合当前架构的发行版本。
        </n-alert>
        <n-form-item label="HTTPS 镜像地址（可选）" :validation-status="mirrorError ? 'error' : undefined"
          :feedback="mirrorError || undefined">
          <n-input v-model:value="installer.mirror" clearable placeholder="例如 https://mirror.example.com，留空使用默认地址" />
        </n-form-item>
        <template v-if="installer.mode === 'install'">
          <div class="form-grid">
            <n-form-item v-for="field in installFields" :key="field.key" :label="field.label">
              <n-input-number v-model:value="installer[field.key]" :precision="0" :max="65535"
                :min="field.key === 'bind_port' || field.key === 'web_server_port' ? 1 : 0" />
            </n-form-item>
          </div>
          <n-form-item label="子域名根域（可选）">
            <n-input v-model:value="installer.sub_domain_host" placeholder="例如 example.com" clearable />
          </n-form-item>
          <n-alert v-if="installWarnings.length || installWebWarnings.length" type="warning">
            <div v-for="warning in [...installWarnings, ...installWebWarnings]" :key="warning">{{ warning }}</div>
          </n-alert>
          <n-alert v-else type="info">HTTP 和 HTTPS 可设为 0 以停用。管理端口仅供本机访问，无需放行。</n-alert>
        </template>
        <n-alert v-else type="info">当前版本 {{ versionLabel(version) }}。更新可能暂时中断连接，请选择合适的时间执行。</n-alert>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button :disabled="pending" @click="installer.show = false">取消</n-button>
          <n-button type="primary" :loading="busy === installer.mode"
          :disabled="pending || !!versionError || !!mirrorError
            || (!installer.manual && (releasesBusy || (!!releaseOptions.length && !installer.version)))
              || (installer.mode === 'install' && !!installWarnings.length)"
            @click="submitPackage(installer.mode)">{{ installer.mode === 'install' ? '开始安装' : '开始更新' }}</n-button>
        </n-space>
      </template>
    </n-modal>

    <n-modal v-model:show="uninstall.show" preset="card" title="卸载 frps" class="frps-modal compact"
      :mask-closable="!pending" :closable="!pending">
      <n-alert type="warning" class="notice">卸载将停止服务并断开所有代理连接，默认保留配置与日志。</n-alert>
      <n-checkbox v-model:checked="uninstall.purge" :disabled="pending">同时删除配置与日志</n-checkbox>
      <div v-if="uninstall.purge" class="ws-muted subtitle">删除后无法恢复，请确认已备份所需配置。</div>
      <template #footer>
        <n-space justify="end">
          <n-button :disabled="pending" @click="uninstall.show = false">取消</n-button>
          <n-button type="error" :disabled="pending" :loading="busy === 'uninstall'" @click="submitPackage('uninstall')">确认卸载</n-button>
        </n-space>
      </template>
    </n-modal>

    <n-modal v-model:show="binding.show" preset="card" :title="bindingTitles[binding.mode]"
      class="frps-modal" :mask-closable="!pending" :closable="!pending">
      <n-space class="notice" align="center">
        <n-tag size="small" :type="proxyTypeMeta(binding.type).tagType">{{ binding.type.toUpperCase() }}</n-tag>
        <strong class="path">{{ binding.name }}</strong>
      </n-space>
      <n-form label-placement="top" :disabled="pending">
        <template v-if="binding.mode === 'create'">
          <n-form-item label="站点名称">
            <n-input v-model:value="binding.siteName" :maxlength="63" placeholder="输入站点名称" />
          </n-form-item>
          <n-form-item label="站点域名">
            <n-input v-model:value="binding.domains" type="textarea" :rows="3" placeholder="每行一个域名，也可用逗号分隔" />
          </n-form-item>
        </template>
        <template v-else-if="binding.mode === 'link'">
          <n-form-item label="反向代理站点">
            <n-select v-model:value="binding.siteId" :loading="sitesBusy" :options="siteOptions" filterable placeholder="选择已有站点" />
          </n-form-item>
          <n-alert v-if="sitesError" type="warning" class="notice">
            读取站点失败。<n-button text type="primary" @click="loadSites">重试</n-button>
          </n-alert>
          <n-alert v-else-if="!sitesBusy && !sites.length" type="info" class="notice">
            暂无反向代理站点，可返回代理列表，选择「一键反代」创建。
          </n-alert>
          <div v-if="selectedSite" class="ws-muted path notice">当前目标 {{ selectedSite.proxy_target || '未设置' }}</div>
          <n-space align="center" class="notice">
            <n-switch v-model:value="binding.syncTarget" /><span>同步更新目标地址</span>
          </n-space>
        </template>
        <n-alert v-else type="warning" class="notice">将覆盖「{{ binding.siteName || '#' + binding.siteId }}」的反代目标，请核对地址。</n-alert>
        <n-form-item v-if="binding.mode === 'create' || binding.syncTarget" label="目标地址">
          <n-input v-model:value="binding.target" placeholder="例如 http://127.0.0.1:8080" />
        </n-form-item>
        <template v-if="binding.mode === 'create'">
          <n-space>
            <n-checkbox v-model:checked="binding.forceHttps">强制 HTTPS</n-checkbox>
            <n-checkbox v-model:checked="binding.websocket">WebSocket</n-checkbox>
            <n-checkbox v-model:checked="binding.sendHost">传递原始 Host</n-checkbox>
          </n-space>
          <div class="ws-muted notice">为站点配置 SSL 证书后，强制 HTTPS 才会生效。</div>
          <n-alert v-if="!['http', 'https'].includes(binding.type)" type="info" class="notice">
            反向代理需要可访问的 HTTP 或 HTTPS 服务。请确认目标协议和端口。
          </n-alert>
        </template>
        <n-form-item label="备注（可选）" :show-feedback="false">
          <n-input v-model:value="binding.remark" placeholder="记录用途或维护信息" />
        </n-form-item>
      </n-form>
      <template #footer>
        <n-space justify="end">
          <n-button :disabled="pending" @click="binding.show = false">取消</n-button>
          <n-button type="primary" :loading="busy === 'binding'"
            :disabled="pending || (binding.mode === 'link' && (!binding.siteId || sitesBusy || sitesError))" @click="saveBinding">
            {{ binding.mode === 'create' ? '创建并关联' : binding.mode === 'link' ? '确认关联' : '确认同步' }}
          </n-button>
        </n-space>
      </template>
    </n-modal>

    <n-modal :show="!!secret" preset="card" title="客户端验证密钥" class="frps-modal compact" @update:show="clearSecret">
      <div class="ws-muted notice">30 秒后自动隐藏。关闭窗口或切换页面也会清除显示内容。</div>
      <code class="secret-value">{{ secret }}</code>
      <template #footer>
        <n-space justify="end">
          <n-button @click="clearSecret">关闭</n-button>
          <n-button type="primary" :loading="secretBusy === 'copy'" @click="revealSecret('copy')">复制</n-button>
        </n-space>
      </template>
    </n-modal>

    <n-drawer :show="trafficOpen" placement="right" width="min(620px, 100vw)" @update:show="closeTraffic">
      <n-drawer-content title="每日流量" closable>
        <div class="split">
          <strong class="path">{{ trafficName }}</strong>
          <n-button size="small" secondary :loading="trafficBusy" @click="openTraffic(trafficName)">刷新</n-button>
        </div>
        <div v-if="trafficBusy" class="waiting"><n-spin /></div>
        <n-alert v-else-if="trafficError" type="warning" class="firewall">加载流量失败，请刷新重试。</n-alert>
        <template v-else-if="traffic.labels.length">
          <div class="traffic-summary">近 {{ traffic.labels.length }} 天合计 · {{ formatTrafficSummary(traffic.totalIn, traffic.totalOut) }}</div>
          <div ref="chartEl" class="traffic-chart" role="img" aria-label="每日入站和出站流量柱状图" />
        </template>
        <n-empty v-else class="waiting" description="暂无每日流量记录" />
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<style scoped>
.frps {
  min-width: 0;
}
.frps > .n-card,
.frps > .n-alert,
.notice,
.toolbar {
  margin-bottom: 14px;
}
.subtitle {
  margin-top: 5px;
  font-size: 13px;
}
.split,
.security {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
}
.identity,
.metric-title,
.protocols > div {
  display: flex;
  align-items: center;
  gap: 8px;
}
.identity {
  gap: 12px;
}
.service-icon {
  display: grid;
  place-items: center;
  width: 44px;
  height: 44px;
  flex: none;
  color: #10b981;
  background: rgba(16, 185, 129, 0.1);
  border-radius: 12px;
}
.service {
  font-size: 20px;
  line-height: 1.3;
}
.metrics,
.onboarding,
.security {
  border-top: 1px solid var(--ws-border);
  padding-top: 16px;
  margin-top: 16px;
}
.metrics,
.protocols,
.form-grid,
.filters {
  display: grid;
  gap: 12px;
  min-width: 0;
}
.metrics {
  grid-template-columns: repeat(6, minmax(0, 1fr));
  font-variant-numeric: tabular-nums;
}
.metrics strong {
  display: block;
  font-weight: 600;
  font-size: clamp(16px, 1.45vw, 21px);
  margin-top: 5px;
}
.metric-title,
.onboarding p,
.traffic-summary {
  color: var(--ws-text-2);
  font-size: 13px;
}
.onboarding p {
  margin: 5px 0 0;
}
.filters {
  flex: 1 1 475px;
  grid-template-columns: minmax(190px, 1fr) 132px 114px;
  max-width: 610px;
  gap: 8px;
}
.protocols {
  grid-template-columns: repeat(auto-fit, minmax(116px, 1fr));
}
.protocols > div,
.secret-value,
.traffic-summary {
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  padding: 12px;
  border-radius: 8px;
  justify-content: space-between;
}
.protocols strong {
  font-size: 17px;
}
.frps h3 {
  margin: 18px 0 12px;
  font-size: 15px;
}
.frps .security h3 {
  margin: 0 0 4px;
}
.firewall,
.config-actions,
.traffic-summary {
  margin-top: 16px;
}
.form-grid {
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 16px;
}
.config-fields {
  grid-template-columns: repeat(auto-fit, minmax(min(235px, 100%), 1fr));
}
.form-grid :deep(.n-input-number) {
  width: 100%;
}
.secret-value {
  display: block;
  user-select: all;
}
.secret-value,
.path {
  overflow-wrap: anywhere;
}
.confirm-copy {
  max-width: min(280px, 70vw);
}
.waiting {
  display: grid;
  place-content: center;
  padding: 54px 0;
}
.traffic-chart {
  width: 100%;
  height: 310px;
  margin-top: 18px;
}
:global(.n-card.frps-modal) {
  width: min(580px, calc(100vw - 28px));
  margin-block: 16px;
}
:global(.n-card.frps-modal.compact) {
  width: min(450px, calc(100vw - 28px));
}
@media (max-width: 1100px) {
  .metrics { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
@media (max-width: 640px) {
  .metrics,
  .filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .filters > :first-child { grid-column: 1 / -1; }
  .identity { align-items: flex-start; }
  .service-icon { width: 36px; height: 36px; }
  .form-grid { grid-template-columns: minmax(0, 1fr); }
  .traffic-chart { height: 250px; }
  .toolbar { gap: 10px; }
}
</style>

import * as api from './client'
import type { TaskItem } from './index'
import type { FrpsPortConfig, FrpsProxyLike, FrpsSaveResult } from '../utils/frps'

export type FrpsAction = 'start' | 'stop' | 'restart' | 'enable' | 'disable' | 'verify'

export interface FrpsServerInfo {
  version?: string
  bindPort?: number
  vhostHTTPPort?: number
  vhostHTTPSPort?: number
  kcpBindPort?: number
  quicBindPort?: number
  subDomainHost?: string
  webServerAddr?: string
  webServerPort?: number
  logLevel?: string
  clientCounts?: number
  curConns?: number
  totalTrafficIn?: number
  totalTrafficOut?: number
  proxyTypeCount?: Record<string, number>
}

export interface FrpsConfig extends Required<FrpsPortConfig> {
  sub_domain_host: string
  web_server_addr?: string
  web_server_user: string
  log_level: string
  log_max_days: number
  enable_prometheus: boolean
  client_secret_masked?: string
  secret_masked?: string
}

// 服务管理器的公开配置使用 web_port 等短名。读入时统一字段，保存时沿用响应的格式。
interface WebFields {
  web_addr?: string
  web_port: number
  web_user: string
}
type PublicConfig = Omit<FrpsConfig, 'web_server_port' | 'web_server_user' | 'web_server_addr'> & WebFields

function readForm(config: FrpsConfig | PublicConfig): FrpsConfig {
  if (!('web_port' in config)) return config
  return {
    ...config, web_server_port: config.web_port, web_server_user: config.web_user, web_server_addr: config.web_addr,
  }
}

function writeForm(config: FrpsConfig) {
  if (!('web_port' in config)) return config
  const { web_server_port, web_server_user, web_server_addr, ...rest } = config
  return { ...rest, web_port: web_server_port, web_user: web_server_user, web_addr: web_server_addr }
}

export interface FrpsAdmin {
  server_info?: FrpsServerInfo | null
  admin_reachable: boolean
  admin_error?: string
  pending_restart?: boolean
}

export interface FrpsWebServer {
  installed: boolean
  id: string
  display: string
  version: string
  running: boolean
  owns_http_80: boolean
  owns_https_443: boolean
  suggested_http_port: number
  suggested_https_port: number
}

export interface FrpsStatus extends FrpsAdmin {
  installed: boolean
  running: boolean
  enabled: boolean
  managed?: boolean
  discovery_source?: string
  web_server_enabled?: boolean
  listening_ports?: number[]
  web_server?: FrpsWebServer
  version: string
  arch: string
  bin_path: string
  conf_path: string
  unit_name: string
  config_summary?: Partial<FrpsConfig>
  ports?: FrpsPortConfig | string[]
  links_count: number
}

interface StatusResponse extends FrpsStatus {
  active?: boolean
  service?: string
  config_file?: string
  config?: PublicConfig
  config_summary?: Partial<FrpsConfig & WebFields>
}

async function getStatus(): Promise<FrpsStatus> {
  const status = await api.get<StatusResponse>('/api/frps/status')
  const cfg = status.config_summary ?? status.config
  return {
    ...status,
    running: status.running ?? status.active ?? false,
    unit_name: status.unit_name || status.service || '',
    conf_path: status.conf_path || status.config_file || '',
    config_summary: cfg && 'web_port' in cfg ? {
      ...cfg, web_server_port: cfg.web_port, web_server_user: cfg.web_user, web_server_addr: cfg.web_addr,
    } : cfg,
  }
}

export interface FrpsRelease {
  tag: string
  version: string
  published_at: string
  name: string
  has_amd64: boolean
  has_arm64: boolean
}

export interface FrpsReleases {
  releases: FrpsRelease[]
  latest: string
  current_arch: string
}

export interface FrpsUpdate {
  version?: string
  mirror?: string
}

export interface FrpsInstall extends FrpsUpdate {
  bind_port?: number
  vhost_http_port?: number
  vhost_https_port?: number
  web_server_port?: number
  sub_domain_host?: string
}

export interface FrpsSite {
  id: number
  name: string
  type: string
  domains: string[]
  proxy_target: string
  enabled: boolean
}

export interface FrpsLinkedSite {
  site_id: number
  site_name?: string
  site_domains?: string[]
  target_url?: string
}

export interface FrpsLinkItem extends FrpsLinkedSite {
  id: number
  site_exists?: boolean
  proxy_name: string
  proxy_type: string
  domain_hint?: string
  suggested_domain?: string
  suggested_target?: string
  remark?: string
  updated_at?: number | string
}

export type FrpsLink = FrpsLinkItem

export interface FrpsProxy extends FrpsProxyLike {
  status: string
  cur_conns?: number
  today_traffic_in?: number
  today_traffic_out?: number
  client_version?: string
  curConns?: number
  todayTrafficIn?: number
  todayTrafficOut?: number
  clientVersion?: string
  linked_sites?: (FrpsLinkedSite | Pick<FrpsSite, 'id' | 'name'>)[]
}

export interface FrpsProxiesResponse extends FrpsAdmin {
  proxies: FrpsProxy[]
}

export interface FrpsLinkInput {
  proxy_name: string
  proxy_type: string
  site_id: number
  sync_target?: boolean
  target_url?: string
  remark?: string
}

export interface FrpsCreateSite {
  proxy_name: string
  proxy_type: string
  site_name: string
  domains: string[]
  target_url: string
  force_https?: boolean
  websocket?: boolean
  send_host?: boolean
  remark?: string
}

export type FrpsSaveConfig = { restart?: boolean } & (
  | { mode: 'form'; config: FrpsConfig }
  | { mode: 'raw'; raw_toml: string }
)

export interface FrpsSaveConfigResponse extends FrpsSaveResult {
  config?: FrpsConfig | PublicConfig
  raw_toml?: string
}

export interface FrpsEnableAdminResponse extends FrpsSaveResult {
  web_port?: number
  web_user?: string
  config?: FrpsConfig | PublicConfig
}

export interface FrpsGatewaySetup {
  site_name?: string
  domains: string[]
  mode: 'http' | 'https' | 'both'
  vhost_http_port?: number
  vhost_https_port?: number
  configure_frps_ports?: boolean
  restart_frps?: boolean
  websocket?: boolean
  remark?: string
}

export interface FrpsGatewayResponse {
  site: Record<string, unknown>
  link: FrpsLinkItem
  target_url: string
  frps_updated?: boolean
  frps_restarted?: boolean
  restart_error?: string
}

export interface FrpsRotateSecretResponse {
  secret_masked: string
  restarted?: boolean
  restart_error?: string
}

type TaskResponse = { task: TaskItem }
type TrafficResponse = { name: string; traffic_in: number[]; traffic_out: number[] }
type LinkResponse = { link: FrpsLinkItem; site?: Record<string, unknown> }
const unlink = (id: number) => api.post<{ ok: boolean; deleted?: boolean | number }>('/api/frps/links/delete', { id })

export const frpsApi = {
  status: getStatus,
  releases: () => api.get<FrpsReleases>('/api/frps/releases'),
  install: (body: FrpsInstall = {}) => api.post<TaskResponse>('/api/frps/install', body),
  update: (body: FrpsUpdate = {}) => api.post<TaskResponse>('/api/frps/update', body),
  uninstall: (body: { purge_config?: boolean } = {}) => api.post<TaskResponse>('/api/frps/uninstall', body),
  action: (action: FrpsAction) => api.post<void>('/api/frps/action', { action }),
  config: async () => {
    const result = await api.get<{ config: FrpsConfig | PublicConfig; raw_toml: string }>('/api/frps/config')
    return { config: readForm(result.config), raw_toml: result.raw_toml }
  },
  saveConfig: (body: FrpsSaveConfig) =>
    api.post<FrpsSaveConfigResponse>('/api/frps/config', body.mode === 'raw' ? body : { ...body, config: writeForm(body.config) }),
  enableAdminApi: (body: { port?: number; user?: string; restart?: boolean }) =>
    api.post<FrpsEnableAdminResponse>('/api/frps/admin/enable', body),
  setupGateway: (body: FrpsGatewaySetup) => api.post<FrpsGatewayResponse>('/api/frps/gateway/setup', body),
  rotateSecret: (restart = false) => api.post<FrpsRotateSecretResponse>('/api/frps/config/rotate-secret', { restart }),
  revealSecret: () => api.post<{ client_secret: string }>('/api/frps/config/reveal-secret', {}),
  proxies: (type = 'all') => api.get<FrpsProxiesResponse>('/api/frps/proxies', { type }),
  traffic: (name: string) => api.get<TrafficResponse>(`/api/frps/traffic?name=${encodeURIComponent(name)}`),
  links: () => api.get<{ links: FrpsLink[] }>('/api/frps/links'),
  link: (body: FrpsLinkInput) => api.post<LinkResponse>('/api/frps/links', body),
  unlink,
  deleteLink: unlink,
  createReverseProxy: (body: FrpsCreateSite) => api.post<Required<LinkResponse>>('/api/frps/reverse-proxy/create', body),
  sites: () => api.get<{ sites: FrpsSite[] }>('/api/frps/sites'),
}

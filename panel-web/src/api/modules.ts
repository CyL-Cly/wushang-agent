// Typed wrappers for the panel HTTP API. Response shapes mirror the C++
// handlers in src/panel/api_*.cpp; unknown extra fields stay accessible through
// the row index signature so new backend fields never break the frontend.
import { get, post, del, upload, apiUrl } from './client'

export type Row = Record<string, any>

// ------------------------- DNS -------------------------

export interface DnsProviderField {
  key: string
  label: string
  hint: string
  secret: boolean
  required: boolean
}

export interface DnsProvider {
  type: string
  name: string
  plugin: string
  can_list: boolean
  fields: DnsProviderField[]
}

export interface DnsAccount extends Row {
  id: number
  name: string
  type: string
  provider_name: string
  remark: string
  created: number
  status: string
  last_sync: number
  last_error: string
  can_list: boolean
  credentials: Record<string, string>
}

export interface DnsZone extends Row {
  id: number
  account_id: number
  account_name: string
  domain: string
  zone_id: string
  provider: string
  status: string
  authoritative: boolean
  auto_issue: boolean
  lost: boolean
  synced_at: number
  records_synced_at?: number
  record_count: number
  supports_records?: boolean
  name_servers: string[]
  cert_status: string
  cert_expires: number
}

export interface DnsRecord extends Row {
  record_id: string
  type: string
  name: string
  value: string
  ttl: number
  priority: number
  line: string
  weight: number
  proxied: number
  values: string[]
}

export interface DdnsRule extends Row {
  id: number
  zone_id: number
  account_id: number
  domain: string
  record_id: string
  name: string
  type: string
  source: string
  iface: string
  interval: number
  enabled: boolean
  last_ip: string
  last_run: number
  last_change: number
  last_result: string
  last_ok: boolean
}

export interface FailoverRule extends Row {
  id: number
  zone_id: number
  account_id: number
  domain: string
  record_id: string
  name: string
  type: string
  primary_ip: string
  backups: string[]
  proto: string
  port: number
  path: string
  check_host: string
  expect_status: string
  expect_body: string
  interval: number
  timeout: number
  fail_threshold: number
  recover_threshold: number
  cooldown: number
  auto_failback: boolean
  mode: string
  enabled: boolean
  active_ip: string
  state: string
  fail_count: number
  ok_count: number
  last_check: number
  last_latency: number
  last_error: string
  last_switch: number
}

export interface HealthCheck extends Row {
  id: number
  rule_id: number
  t: number
  target_ip: string
  ok: boolean
  latency_ms: number
  status_code: number
  error: string
}

export const dnsApi = {
  providers: () => get<DnsProvider[]>('/api/dns/providers'),
  accounts: () => get<DnsAccount[]>('/api/dns/accounts'),
  addAccount: (body: Row) => post<DnsAccount & { sync_task?: Row }>('/api/dns/accounts', body),
  updateAccount: (id: number | string, body: Row) => post<DnsAccount & { sync_task?: Row }>(`/api/dns/accounts/${id}`, body),
  testAccount: (body: Row) =>
    post<{ ok: boolean; can_list: boolean; count: number; domains?: string[]; message?: string }>(
      '/api/dns/accounts/test',
      body,
    ),
  syncAccount: (id: number | string) => post<Row>(`/api/dns/accounts/${id}/sync`),
  deleteAccount: (id: number | string, force = false) =>
    del<Row>(`/api/dns/accounts/${id}`, {}, force ? { force: 1 } : undefined),
  zones: (accountId?: number | string) => get<DnsZone[]>('/api/dns/zones', { account_id: accountId }),
  updateZone: (id: number | string, body: Row) =>
    post<{ ok: boolean; issue_tasks?: number; issue_task_ids?: string[] }>(`/api/dns/zones/${id}`, body),

  records: (zoneId: number | string, query: Row = {}) =>
    get<{ zone: Row; records: DnsRecord[] }>('/api/dns/records', { zone_id: zoneId, ...query }),
  syncRecords: (zoneId: number | string) => post<{ zone: Row; records: DnsRecord[]; count: number }>('/api/dns/records/sync', { zone_id: zoneId }),
  addRecord: (body: Row) => post<{ record: DnsRecord; conflicts: Array<{ kind: string; detail: string }> }>('/api/dns/records', body),
  updateRecord: (id: string, body: Row) =>
    post<{ record: DnsRecord; conflicts: Array<{ kind: string; detail: string }> }>(`/api/dns/records/${encodeURIComponent(id)}`, body),
  deleteRecord: (zoneId: number | string, id: string, value = '') =>
    del<Row>(`/api/dns/records/${encodeURIComponent(id)}`, {}, { zone_id: zoneId, value }),
  batchRecords: (body: Row) => post<{ results: Row[]; ok: number; failed: number; dry_run: boolean }>('/api/dns/records/batch', body),
  importRecords: (body: Row) => post<{ results: Row[]; ok: number; failed: number; dry_run: boolean }>('/api/dns/records/import', body),
  exportRecords: (zoneId: number | string, refresh = false) =>
    get<{ domain: string; provider: string; exported_at: number; records: DnsRecord[] }>('/api/dns/records/export', {
      zone_id: zoneId,
      refresh: refresh ? 1 : undefined,
    }),
  recordHistory: (zoneId: number | string, limit = 200) =>
    get<Row[]>('/api/dns/records/history', { zone_id: zoneId, limit }),
  checkResolve: (domain: string, type = 'A') =>
    post<{ domain: string; type: string; ok: boolean; values: string[]; error?: string }>('/api/dns/records/check', { domain, type }),
  replaceIp: (body: Row) => post<{ matched: number; changed: number; dry_run: boolean; errors: string[] }>('/api/dns/records/replace-ip', body),

  ddns: (zoneId?: number | string) => get<{ rules: DdnsRule[]; note: string }>('/api/dns/ddns', { zone_id: zoneId }),
  createDdns: (body: Row) => post<DdnsRule>('/api/dns/ddns', body),
  updateDdns: (id: number | string, body: Row) => post<DdnsRule>(`/api/dns/ddns/${id}`, body),
  deleteDdns: (id: number | string) => del<Row>(`/api/dns/ddns/${id}`),
  runDdns: (id: number | string) =>
    post<{ ok: boolean; changed: boolean; skipped: boolean; verified: boolean; ip: string; message: string; rule: DdnsRule }>(
      `/api/dns/ddns/${id}/run`,
    ),
  ddnsHistory: (id: number | string, limit = 100) => get<{ history: Row[] }>(`/api/dns/ddns/${id}/history`, { limit }),

  failover: (zoneId?: number | string) => get<{ rules: FailoverRule[]; note: string }>('/api/dns/failover', { zone_id: zoneId }),
  createFailover: (body: Row) => post<FailoverRule>('/api/dns/failover', body),
  updateFailover: (id: number | string, body: Row) => post<FailoverRule>(`/api/dns/failover/${id}`, body),
  deleteFailover: (id: number | string) => del<Row>(`/api/dns/failover/${id}`),
  switchFailover: (id: number | string, ip: string) => post<{ ok: boolean; rule: FailoverRule }>(`/api/dns/failover/${id}/switch`, { ip }),
  checkFailover: (id: number | string) =>
    post<{ ok: boolean; switched: boolean; event: string; message: string; status_code: number; latency_ms: number; rule: FailoverRule }>(
      `/api/dns/failover/${id}/check`,
    ),
  failoverHistory: (id: number | string, limit = 100) =>
    get<{ history: Row[]; checks: Row[] }>(`/api/dns/failover/${id}/history`, { limit }),
  health: (ruleId?: number | string, limit = 100) => get<{ checks: HealthCheck[] }>('/api/dns/health', { rule_id: ruleId, limit }),
}

// ------------------------- certificates -------------------------

export interface AcmeOrder {
  id?: number
  cert_id?: number
  kind: string
  status: string
  attempts?: number
  last_error?: string
  message?: string
  next_retry?: number
  updated?: number
}

export interface Certificate extends Row {
  id: number
  domain: string
  covers: string
  account_id: number
  account_name: string
  provider: string
  provider_name: string
  status: string
  message: string
  staging: boolean
  auto_renew: boolean
  acme_orders?: AcmeOrder[]
  last_error?: string
  next_retry?: number
  last_renew: number
  last_renew_result: string
  next_renew: number
  expires: number
  days_left?: number
  not_after?: string
  not_before?: string
  san: string
  issuer: string
  ca: string
  acme_ca?: string
  fingerprint: string
  algorithm: string
  version?: string
  deployed_sites: number
}

export interface CaProviderInfo {
  id: string
  name: string
  supports_staging: boolean
  needs_eab: boolean
  ready: boolean
  registered: boolean
  eab_configured: boolean
}

export interface CaSettings {
  default_ca: string
  email: string
  google_registered: boolean
  google_eab_configured: boolean
  google_eab_kid: string
  google_eab_hmac_set: boolean
  cas: CaProviderInfo[]
}

export const certApi = {
  list: (query: Row = {}) => get<Certificate[]>('/api/certificates', query),
  issue: (body: Row) => post<{ tasks: Row[] }>('/api/certificates/issue', body),
  renew: (body: Row) => post<Row | Row[]>('/api/certificates/renew', body),
  upload: (body: Row) => post<{ cert: Certificate; matched?: number; deployed?: number; skipped_locked?: number; error?: string }>('/api/certificates/upload', body),
  update: (id: number | string, body: Row) => post<Certificate>(`/api/certificates/${id}`, body),
  deploy: (id: number | string, body: Row = {}) =>
    post<{ matched: number; deployed: number; skipped_locked: number; error: string }>(`/api/certificates/${id}/deploy`, body),
  // Batch deployment goes through the same route with an `ids` array; the id in
  // the path is only used for routing and must be one of the batch members.
  deployBatch: (ids: Array<number | string>) =>
    ids.length ? post<Row[]>(`/api/certificates/${ids[0]}/deploy`, { ids }) : Promise.resolve([] as Row[]),
  versions: (id: number | string) => get<Row[]>(`/api/certificates/${id}/versions`),
  rollback: (id: number | string, version: string) => post<Row>(`/api/certificates/${id}/rollback`, { version }),
  bindPanel: (id: number | string) => post<{ domain: string; rebound: boolean }>(`/api/certificates/${id}/panel`),
  remove: (id: number | string) => del<Row>(`/api/dns/certs/${id}`),
  renewal: () => get<Row & { acme_orders?: AcmeOrder[] }>('/api/dns/renewal'),
  installRenewal: (body: Row = {}) => post<Row>('/api/dns/renewal', body),
  caSettings: () => get<CaSettings>('/api/certificates/ca'),
  saveCaSettings: (body: Row) => post<CaSettings>('/api/certificates/ca', body),
}

// ------------------------- sites & web server -------------------------

export interface SiteDomainDetail {
  host: string
  port: number
  primary: boolean
}

export interface Site extends Row {
  id: number
  source?: 'baota'
  name: string
  type: string
  domains: string[]
  domain_details?: SiteDomainDetail[]
  root: string
  proxy_target: string
  proxy_opts: Row
  rewrite: Row[]
  ssl: boolean
  ssl_mode: string
  force_https: boolean
  rewrite_rules: string
  waf: boolean
  remark: string
  enabled: boolean
  custom_config: boolean
  created: number
  access_log: string
  error_log: string
  config_exists?: boolean
}

export interface SiteSelftestStep {
  id: string
  title: string
  ok: boolean
  detail: string
  duration_ms: number
}

export interface SiteSelftestResult {
  ok: boolean
  domain: string
  ip: string
  record_type: string
  keep: boolean
  kept: boolean
  url: string
  site_id: number
  site_name: string
  duration_ms: number
  steps: SiteSelftestStep[]
}

export const siteApi = {
  list: () => get<Site[]>('/api/sites'),
  takeover: (site: Site) =>
    post<Site & { backup: string }>('/api/sites/takeover', { id: site.id, name: site.name, confirm: true }),
  create: (body: Row) =>
    post<Site & { dns?: { count: number; created: string[]; existing: string[]; errors: string[] } }>('/api/sites', body),
  dnsIp: (source: 'public4' | 'public6') => post<{ ip: string }>('/api/sites/dns-ip', { source }),
  selftest: (body: Row) => post<SiteSelftestResult>('/api/sites/selftest', body),
  detail: (id: number | string) => get<Site>(`/api/sites/${id}`),
  update: (id: number | string, body: Row) => post<Site>(`/api/sites/${id}`, body),
  addDomains: (id: number | string, domains: string[] | string) =>
    post<Site>(`/api/sites/${id}/domains`, { domains }),
  updateDomain: (id: number | string, old_domain: string, new_domain: string) =>
    post<Site>(`/api/sites/${id}/domains/update`, { old_domain, new_domain }),
  deleteDomain: (id: number | string, domain: string) =>
    post<Site>(`/api/sites/${id}/domains/delete`, { domain }),
  action: (id: number | string, action: string) => post<Row>(`/api/sites/${id}/action`, { action }),
  config: (id: number | string) => get<{ path: string; content: string; custom: boolean }>(`/api/sites/${id}/config`),
  saveConfig: (id: number | string, body: Row) => post<Row>(`/api/sites/${id}/config`, body),
  logs: (id: number | string, type: 'access' | 'error' = 'access', lines = 200) =>
    get<{ lines: string[]; path: string }>(`/api/sites/${id}/logs`, { type, lines }),
  stats: (id: number | string) => get<Row>(`/api/sites/${id}/stats`),
  ssl: (id: number | string) => get<Row>(`/api/sites/${id}/ssl`),
  setSsl: (id: number | string, body: Row) => post<Site>(`/api/sites/${id}/ssl`, body),

  webInfo: () => get<Row>('/api/webserver'),
  webAction: (action: string) => post<{ output: string; running?: boolean }>('/api/webserver/action', { action }),
  webConfig: () => get<{ path: string; content: string }>('/api/webserver/config'),
  saveWebConfig: (content: string) => post<{ output: string }>('/api/webserver/config', { content }),
}

// ------------------------- web server (OpenResty / Nginx) -------------------------

export interface WebServerModule extends Row {
  id: string
  name: string
  flag: string
  desc: string
}

export interface WebServerAddon extends Row {
  id: string
  name: string
  desc: string
  servers: string[]
}

export interface WebServerModuleCatalog {
  modules: WebServerModule[]
  addons: WebServerAddon[]
  module_defaults?: Record<string, string[]>
  addon_defaults: Record<string, string[]>
  defaults: string[]
}

export interface WebServerStoredVersion extends Row {
  version: string
  current: boolean
}

export interface WebServerVersions extends Row {
  id: string
  display: string
  installed: boolean
  current: string
  previous: string
  stored: WebServerStoredVersion[]
  upstream: string[]
  latest: string
  error: string
}

export interface WebServerStatus extends Row {
  id: string
  display: string
  installed: boolean
  bin: string
  config_path: string
  unit: string
  version: string
  current: string
  previous: string
  pid: number
  running: boolean
  autostart: string
  compile_args?: string[]
  modules?: string[]
  connections: number
  connections_established: number
}

export interface ConfigRevision extends Row {
  ts: number
  size: number
  note: string
}

export const webserverApi = {
  // Currently active server (the one site configurations are written for).
  active: () => get<Row>('/api/webserver'),
  versions: (id: string) => get<WebServerVersions>('/api/webserver/versions', { id }),
  status: (id: string) => get<WebServerStatus>('/api/webserver/status', { id }),
  modules: () => get<WebServerModuleCatalog>('/api/webserver/modules'),
  install: (body: Row) => post<Row>('/api/webserver/install', body),
  switchVersion: (id: string, version: string) => post<Row>('/api/webserver/switch', { id, version }),
  rollback: (id: string) => post<Row>('/api/webserver/rollback', { id }),
  removeVersion: (id: string, version: string) => post<Row>('/api/webserver/version/remove', { id, version }),
  autostart: (id: string, enable: boolean) => post<Row>('/api/webserver/autostart', { id, enable }),
  action: (id: string, action: string) => post<{ output: string; running?: boolean }>('/api/webserver/action', { id, action }),
  config: (id: string) => get<{ path: string; content: string }>('/api/webserver/config', { id }),
  saveConfig: (id: string, content: string) => post<{ output: string }>('/api/webserver/config', { id, content }),
  testConfig: (id: string, content?: string) =>
    post<{ ok: boolean; output: string }>('/api/webserver/config/test', content === undefined ? { id } : { id, content }),
  configHistory: (id: string) => get<{ id: string; items: ConfigRevision[] }>('/api/webserver/config/history', { id }),
  configRevision: (id: string, ts: number) => get<{ ts: number; content: string }>('/api/webserver/config/revision', { id, ts }),
  restoreConfig: (id: string, ts: number) => post<Row>('/api/webserver/config/restore', { id, ts }),
  siteConfigHistory: (siteId: number | string) =>
    get<{ site: string; items: ConfigRevision[] }>(`/api/sites/${siteId}/config/history`),
  siteConfigRevision: (siteId: number | string, ts: number) =>
    get<{ ts: number; content: string }>(`/api/sites/${siteId}/config/revision`, { ts }),
  restoreSiteConfig: (siteId: number | string, ts: number) => post<Row>(`/api/sites/${siteId}/config/restore`, { ts }),
}

// ------------------------- files -------------------------

export interface FileEntry extends Row {
  name: string
  path: string
  is_dir: boolean
  is_link: boolean
  size: number
  mode: number
  perm: string
  mtime: number
  owner: string
  group: string
  uid: number
  gid: number
}

export const fileApi = {
  list: (path: string) => get<{ path: string; parent: string; entries: FileEntry[]; usage: Row }>('/api/files', { path }),
  read: (path: string) => get<{ path: string; content: string; size: number; perm: string }>('/api/files/read', { path }),
  write: (path: string, content: string) => post<Row>('/api/files/write', { path, content }),
  create: (path: string, type: 'file' | 'dir') => post<Row>('/api/files/create', { path, type }),
  rename: (path: string, name: string) => post<Row>('/api/files/rename', { path, name }),
  remove: (paths: string[], permanent = false) => post<{ trashed: string[] }>('/api/files/delete', { paths, permanent }),
  copy: (target: string, paths: string[]) => post<{ done: string[] }>('/api/files/copy', { target, paths }),
  move: (target: string, paths: string[]) => post<{ done: string[] }>('/api/files/move', { target, paths }),
  chmod: (path: string, mode: string) => post<Row>('/api/files/chmod', { path, mode }),
  compress: (paths: string[], format: 'zip' | 'tar.gz' = 'zip', target = '') =>
    post<{ target: string }>('/api/files/compress', { paths, format, target }),
  decompress: (path: string, target = '') => post<{ target: string }>('/api/files/decompress', { path, target }),
  upload: (dir: string, file: File, overwrite = false) =>
    upload<{ path: string; size: number }>(
      '/api/files/upload',
      { path: dir, name: file.name, overwrite: overwrite ? 1 : undefined },
      file,
      file.type || 'application/octet-stream',
    ),
  downloadUrl: (path: string) => apiUrl('/api/files/download', { path }),
  search: (path: string, q: string) => get<{ items: FileEntry[] }>('/api/files/search', { path, q }),
  trash: () => get<Row[]>('/api/files/trash'),
  restore: (ids: string[]) => post<{ restored: string[] }>('/api/files/trash/restore', { ids }),
  emptyTrash: () => post<Row>('/api/files/trash/empty'),
  deleteTrash: (id: string) => del<Row>(`/api/files/trash/${id}`),
}

// ------------------------- cron -------------------------

export interface CronJob extends Row {
  id: number
  name: string
  expr: string
  command: string
  enabled: boolean
  remark: string
  last_run: number
  last_status: string
  created: number
}

export const cronApi = {
  list: () => get<CronJob[]>('/api/cron'),
  create: (body: Row) => post<Row>('/api/cron', body),
  update: (id: number | string, body: Row) => post<Row>(`/api/cron/${id}`, body),
  remove: (id: number | string) => del<Row>(`/api/cron/${id}`),
  toggle: (id: number | string) => post<{ enabled: boolean }>(`/api/cron/${id}/toggle`),
  run: (id: number | string) => post<Row>(`/api/cron/${id}/run`),
  logs: (id: number | string) => get<string[]>(`/api/cron/${id}/logs`),
}

// ------------------------- docker -------------------------

export const dockerApi = {
  overview: () => get<Row>('/api/docker'),
  containers: () => get<Row[]>('/api/docker/containers'),
  createContainer: (body: Row) => post<{ output: string }>('/api/docker/containers/create', body),
  containerAction: (id: string, action: string) => post<{ output: string }>(`/api/docker/containers/${id}/action`, { action }),
  containerLogs: (id: string, lines = 300) => get<{ output: string }>(`/api/docker/containers/${id}/logs`, { lines }),
  inspect: (id: string) => get<Row>(`/api/docker/containers/${id}/inspect`),
  stats: () => get<Row[]>('/api/docker/stats'),
  images: () => get<Row[]>('/api/docker/images'),
  pull: (image: string) => post<Row>('/api/docker/images/pull', { image }),
  removeImage: (id: string, force = false) => post<{ output: string }>('/api/docker/images/remove', { id, force }),
  networks: () => get<Row[]>('/api/docker/networks'),
  volumes: () => get<Row[]>('/api/docker/volumes'),
  compose: () => get<Row[]>('/api/docker/compose'),
  composeAction: (name: string, action: string, content?: string) =>
    post<{ output?: string; saved?: boolean; removed?: boolean }>(`/api/docker/compose/${encodeURIComponent(name)}/action`, {
      action,
      ...(content !== undefined ? { content } : {}),
    }),
}

// ------------------------- security / WAF -------------------------

export const securityApi = {
  overview: () => get<Row>('/api/security/overview'),
  scan: () => post<{ time: number; items: Row[]; high: number; medium: number }>('/api/security/scan'),
  firewall: () => get<Row>('/api/security/firewall'),
  addRule: (body: Row) => post<Row>('/api/security/firewall/rule', body),
  deleteRule: (num: number | string) => post<Row>('/api/security/firewall/delete', { num }),
  toggleFirewall: (enable: boolean) => post<Row>('/api/security/firewall/toggle', { enable }),
  defaultPolicy: (policy: string) => post<Row>('/api/security/firewall/default', { policy }),
  ssh: () => get<Row>('/api/security/ssh'),
  saveSsh: (body: Row) => post<{ output: string; reloaded: boolean }>('/api/security/ssh', body),
  sshLogins: () => get<{ logins: string[]; failed: string[] }>('/api/security/ssh-logins'),
  fail2ban: () => get<Row>('/api/security/fail2ban'),
  fail2banAction: (jail: string, ip: string, action: 'ban' | 'unban') =>
    post<{ output: string }>('/api/security/fail2ban/action', { jail, ip, action }),
  crypto: () => get<Row>('/api/security/crypto'),
  saveCrypto: (body: Row) => post<Row>('/api/security/crypto', body),
}

export const wafApi = {
  get: () => get<Row>('/api/waf'),
  save: (body: Row) => post<{ saved: boolean }>('/api/waf/settings', body),
  addIp: (ip: string, mode: 'block' | 'allow', remark = '') => post<Row>('/api/waf/ips', { ip, mode, remark }),
  removeIp: (id: number | string) => del<Row>(`/api/waf/ips/${id}`),
  logs: (lines = 200) => get<Row[]>('/api/waf/logs', { lines }),
  clearLogs: () => post<Row>('/api/waf/logs/clear'),
}

// ------------------------- monitor / logs / backup -------------------------

export const monitorApi = {
  history: (query: Row = {}) => get<Row[]>('/api/monitor/history', query),
  processes: () => get<{ items: Row[] }>('/api/monitor/processes'),
  kill: (pid: number, signal = 15) => post<Row>('/api/monitor/kill', { pid, signal }),
  network: () => get<Row>('/api/monitor/network'),
}

export const logApi = {
  list: () => get<Array<{ name: string; files: Array<{ name: string; path: string; size: number; mtime: number }> }>>('/api/logs'),
  tail: (path: string, lines = 300, grep = '') => get<{ path: string; size: number; lines: string[] }>('/api/logs/tail', { path, lines, grep }),
  clear: (path: string) => post<Row>('/api/logs/clear', { path }),
  dmesg: () => get<Row>('/api/logs/dmesg'),
}

export const backupApi = {
  list: () => get<Row[]>('/api/backup'),
  create: () => post<{ name: string; size: number }>('/api/backup'),
  downloadUrl: (name: string) => apiUrl('/api/backup/download', { name }),
  remove: (name: string) => post<Row>('/api/backup/delete', { name }),
  restore: (name: string) => post<{ restart: boolean }>('/api/backup/restore', { name }),
}

// ------------------------- software / services -------------------------

export const softwareApi = {
  list: () => get<Row>('/api/software'),
  versions: (type: string) => get<Row>('/api/software/versions', { type }),
  install: (body: Row) => post<Row>('/api/software/install', body),
  action: (id: string, action: string) => post<{ output: string; ok: boolean }>('/api/software/action', { id, action }),
  uninstall: (body: Row) => post<Row>('/api/software/uninstall', body),
  setWebServer: (id: string) => post<{ webserver: string }>('/api/software/webserver', { id }),
}

export interface NodeRemoteVersion {
  version: string
  lts: string
}

export interface NodeInstalledVersion {
  version: string
  path?: string
  current: boolean
}

export const nodeApi = {
  versions: () =>
    get<{ remote: NodeRemoteVersion[]; current: string; installed: NodeInstalledVersion[] }>('/api/node/versions'),
  setDefault: (version: string) => post<{ version: string }>('/api/node/default', { version }),
}

export interface AppStoreSource extends Row {
  trusted?: boolean
  id: number
  name: string
  url: string
  enabled: boolean
  builtin: boolean
  last_sync: number
  last_error: string
  created: number
}

export interface AppStoreItem extends Row {
  trusted: boolean
  id: string
  name: string
  version: string
  category: string
  description: string
  homepage: string
  arch: string[]
  install_type: string
  install_command: string
  install_script_url: string
  source_url: string
  install_sha256: string
  uninstall_sha256: string
  uninstall_command: string
  check_path: string
  service_name: string
  source_id: number
  source_name: string
  arch_supported: boolean
  installed: boolean
  installed_version: string
  update_available: boolean
  running: boolean
}

export const softwareStoreApi = {
  list: (refresh = false) =>
    get<{ host_arch: string; default_source_url: string; sources: AppStoreSource[]; apps: AppStoreItem[] }>(
      '/api/software/store',
      refresh ? { refresh: 1 } : undefined,
    ),
  sync: (sourceId?: number) => post<Array<{ id: number; name: string; ok: boolean; error: string }>>('/api/software/store/sync', sourceId ? { source_id: sourceId } : {}),
  sources: () => get<AppStoreSource[]>('/api/software/store/sources'),
  addSource: (body: { name: string; url: string; enabled?: boolean }) => post<AppStoreSource>('/api/software/store/sources', body),
  updateSource: (id: number | string, body: { name?: string; url?: string; enabled?: boolean }) =>
    post<AppStoreSource>(`/api/software/store/sources/${id}`, body),
  deleteSource: (id: number | string) => del<Row>(`/api/software/store/sources/${id}`),
  review: (app: AppStoreItem, uninstall: boolean) =>
    post<{ token: string }>('/api/software/store/review', {
      id: app.id, source_id: app.source_id, source_url: app.source_url, action: uninstall ? 'uninstall' : 'install',
      sha256: uninstall ? app.uninstall_sha256 : app.install_sha256,
    }),
  install: (app: AppStoreItem, risk_token?: string) =>
    post<Row>('/api/software/store/install', { id: app.id, source_id: app.source_id, sha256: app.install_sha256, risk_token }),
  uninstall: (app: AppStoreItem, risk_token?: string) =>
    post<Row>('/api/software/store/uninstall', { id: app.id, source_id: app.source_id, sha256: app.uninstall_sha256, risk_token }),
  action: (id: string, action: string) => post<{ output: string; ok: boolean }>('/api/software/store/action', { id, action }),
}

export const serviceApi = {
  list: () => get<Row[]>('/api/services'),
  action: (unit: string, action: string) => post<{ output: string; ok: boolean }>('/api/services/action', { unit, action }),
  logs: (unit: string) => get<{ output: string }>('/api/services/logs', { unit }),
}

// ------------------------- accounts / settings -------------------------

export const accountApi = {
  users: () => get<Row[]>('/api/users'),
  createUser: (username: string, password: string, role: string) => post<Row>('/api/users', { username, password, role }),
  updateUser: (id: number | string, body: Row) => post<Row>(`/api/users/${id}`, body),
  deleteUser: (id: number | string) => del<Row>(`/api/users/${id}`),
  resetPassword: (id: number | string, password: string) => post<Row>(`/api/users/${id}/password`, { password }),
  changePassword: (oldPw: string, newPw: string) => post<Row>('/api/auth/password', { old: oldPw, new: newPw }),
  sessions: () => get<Row[]>('/api/sessions'),
  revokeSession: (id: number | string) => del<Row>(`/api/sessions/${id}`),
  revokeOthers: () => post<Row>('/api/sessions/revoke-others'),
  loginEvents: (limit = 200) => get<Row[]>('/api/sessions/login-events', { limit }),
  unban: (ip: string) => post<Row>('/api/access/unban', { ip }),
  entry: () => get<{ entry: string; changed: number }>('/api/access/entry'),
  setEntry: (body: { entry?: string; reset?: boolean }) => post<{ entry: string }>('/api/access/entry', body),
}

export const settingsApi = {
  get: () => get<Row>('/api/settings'),
  save: (body: Row) => post<Row>('/api/settings', body),
}

export * from './frps'

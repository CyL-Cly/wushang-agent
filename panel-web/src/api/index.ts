import { get, post, request } from './client'

export interface UserInfo {
  name: string
  role: string
  must_change?: boolean
}

export interface AuthStatus {
  logged_in: boolean
  panel_name?: string
  version?: string
  entry?: string
  user?: UserInfo
}

export interface LoginResult {
  panel_name?: string
  version?: string
  user: UserInfo
}

export interface OverviewHost {
  hostname: string
  os: string
  kernel: string
  arch: string
  cpu_model: string
  cores: number
  uptime: number
  boot_time: number
  ips: string[]
  public_ip?: string
}

export interface OverviewDisk {
  device: string
  mount: string
  fs?: string
  total: number
  used: number
  avail?: number
  percent: number
}

export interface OverviewDiagnostics {
  db_bytes?: number
  wal_bytes?: number
  rss_bytes?: number
  monitor_rows?: number
  cert_cooldown_count?: number
}

export interface OverviewData {
  time: number
  diagnostics?: OverviewDiagnostics
  host: OverviewHost
  cpu: { usage: number; cores: number; model: string; load: number[]; processes?: number }
  mem: {
    total: number
    used: number
    available: number
    cached?: number
    percent: number
    swap_total: number
    swap_used: number
  }
  disks: OverviewDisk[]
  net: {
    up: number
    down: number
    total_up?: number
    total_down?: number
    interfaces?: Array<{ name: string; rx: number; tx: number; rx_speed: number; tx_speed: number }>
  }
  io: { read: number; write: number; read_total?: number; write_total?: number }
  counts: { sites: number; sites_enabled: number; [k: string]: number }
  chart: { cpu: number[]; mem: number[]; net_in: number[]; net_out: number[]; t: number[] }
}

export interface PanelSettings {
  panel_name?: string
  [k: string]: unknown
}

export interface PanelUpdateInfo {
  current: string
  latest: string
  has_update: boolean
  size: number
  sha256: string
  release_url: string
  can_upgrade: boolean
  upgrade_hint: string
  checked_at: number
}

export interface PanelUpdateApplyResult {
  started: boolean
  up_to_date: boolean
  current: string
  target?: string
  latest?: string
}

export interface TaskItem {
  id: string
  name?: string
  kind?: string
  status?: number | string
  state?: string
  state_label?: string
  progress?: number
  attempts?: number
  max_attempts?: number
  retry_at?: number
  created?: number
  started?: number
  finished?: number
  exit_code?: number | null
  result?: string
  log?: string
  payload?: string
  [k: string]: unknown
}

export interface TaskRun extends Pick<TaskItem, 'state' | 'status' | 'state_label' | 'started' | 'finished' | 'exit_code'> {
  attempt?: number
  attempt_no?: number
}

export interface TaskDetail extends TaskItem {
  children?: TaskItem[]
  runs?: TaskRun[]
  task_runs?: TaskRun[]
}

export const api = {
  status: (silent401 = false) => request<AuthStatus>('/api/auth/status', { silent401 }),
  login: (username: string, password: string) =>
    post<LoginResult>('/api/auth/login', { username, password }),
  logout: () => post<Record<string, unknown>>('/api/auth/logout', {}),
  changePassword: (oldPwd: string, newPwd: string) =>
    post<Record<string, unknown>>('/api/auth/password', { old: oldPwd, new: newPwd }),
  checkUpdate: () => get<PanelUpdateInfo>('/api/panel/update'),
  applyUpdate: () => post<PanelUpdateApplyResult>('/api/panel/update/apply', {}),
  overview: (diagnostics = false) => get<OverviewData>('/api/overview', diagnostics ? { diagnostics: 1 } : undefined),
  settings: () => get<PanelSettings>('/api/settings'),
  tasks: () => get<{ tasks?: TaskItem[] } | TaskItem[]>('/api/tasks'),
  task: (id: string) => get<TaskDetail>(`/api/tasks/${encodeURIComponent(id)}`),
  taskAction: (id: string, action: 'cancel' | 'retry' | 'pause' | 'resume') =>
    post<Record<string, unknown>>(`/api/tasks/${encodeURIComponent(id)}/${action}`, {}),
}

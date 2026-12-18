import { get, post } from './client'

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
  token?: string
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

export interface OverviewData {
  time: number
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
  result?: string
  log?: string
  payload?: string
  [k: string]: unknown
}

export interface TaskDetail extends TaskItem {
  children?: TaskItem[]
}

export const api = {
  status: () => get<AuthStatus>('/api/auth/status'),
  login: (username: string, password: string) =>
    post<LoginResult>('/api/auth/login', { username, password }),
  logout: () => post<Record<string, unknown>>('/api/auth/logout', {}),
  changePassword: (oldPwd: string, newPwd: string) =>
    post<Record<string, unknown>>('/api/auth/password', { old: oldPwd, new: newPwd }),
  overview: () => get<OverviewData>('/api/overview'),
  settings: () => get<PanelSettings>('/api/settings'),
  tasks: () => get<{ tasks?: TaskItem[] } | TaskItem[]>('/api/tasks'),
  task: (id: string) => get<TaskDetail>(`/api/tasks/${encodeURIComponent(id)}`),
  taskAction: (id: string, action: 'cancel' | 'retry' | 'pause' | 'resume') =>
    post<Record<string, unknown>>(`/api/tasks/${encodeURIComponent(id)}/${action}`, {}),
}
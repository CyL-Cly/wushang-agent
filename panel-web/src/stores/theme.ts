import { defineStore } from 'pinia'

export type ThemeMode = 'light' | 'dark' | 'system'
export type AccentKey = 'emerald' | 'blue' | 'cyan' | 'violet'

export interface AccentPalette {
  key: AccentKey
  name: string
  primary: string
  hover: string
  pressed: string
  soft: string
  softDark: string
  gradient: string
}

export const ACCENT_PRESETS: AccentPalette[] = [
  {
    key: 'emerald',
    name: '宝塔绿',
    primary: '#20a53a',
    hover: '#27b844',
    pressed: '#198a2f',
    soft: 'rgba(32, 165, 58, 0.12)',
    softDark: 'rgba(34, 197, 94, 0.16)',
    gradient: 'linear-gradient(135deg, #20a53a, #16a34a)',
  },
  {
    key: 'blue',
    name: '极光蓝',
    primary: '#2563eb',
    hover: '#3b82f6',
    pressed: '#1d4ed8',
    soft: 'rgba(37, 99, 235, 0.12)',
    softDark: 'rgba(59, 130, 246, 0.18)',
    gradient: 'linear-gradient(135deg, #2563eb, #0ea5e9)',
  },
  {
    key: 'cyan',
    name: '深海青',
    primary: '#0891b2',
    hover: '#06b6d4',
    pressed: '#0e7490',
    soft: 'rgba(8, 145, 178, 0.12)',
    softDark: 'rgba(6, 182, 212, 0.18)',
    gradient: 'linear-gradient(135deg, #0891b2, #14b8a6)',
  },
  {
    key: 'violet',
    name: '紫罗兰',
    primary: '#7c3aed',
    hover: '#8b5cf6',
    pressed: '#6d28d9',
    soft: 'rgba(124, 58, 237, 0.12)',
    softDark: 'rgba(139, 92, 246, 0.18)',
    gradient: 'linear-gradient(135deg, #7c3aed, #6366f1)',
  },
]

const STORAGE_KEY = 'wushang.theme'
const ACCENT_STORAGE_KEY = 'wushang.accent'

function systemDark(): boolean {
  return typeof window !== 'undefined' && window.matchMedia
    ? window.matchMedia('(prefers-color-scheme: dark)').matches
    : false
}

function readStoredAccent(): AccentKey {
  try {
    const val = localStorage.getItem(ACCENT_STORAGE_KEY) as AccentKey | null
    if (val && ACCENT_PRESETS.some((p) => p.key === val)) return val
  } catch {
    // 忽略存储异常
  }
  return 'emerald'
}

function readStoredMode(): ThemeMode {
  try {
    const val = localStorage.getItem(STORAGE_KEY) as ThemeMode | null
    if (val === 'light' || val === 'dark' || val === 'system') return val
  } catch {
    // 忽略存储异常
  }
  return 'system'
}

interface ThemeState {
  mode: ThemeMode
  accent: AccentKey
  systemDark: boolean
}

export const useThemeStore = defineStore('theme', {
  state: (): ThemeState => ({
    mode: readStoredMode(),
    accent: readStoredAccent(),
    systemDark: systemDark(),
  }),
  getters: {
    isDark: (s) => (s.mode === 'dark' ? true : s.mode === 'light' ? false : s.systemDark),
    palette: (s): AccentPalette => ACCENT_PRESETS.find((p) => p.key === s.accent) || ACCENT_PRESETS[0],
    primary(): string {
      return this.palette.primary
    },
  },
  actions: {
    setMode(mode: ThemeMode) {
      this.mode = mode
      try {
        localStorage.setItem(STORAGE_KEY, mode)
      } catch {
        // 忽略存储异常（隐私模式等）
      }
      this.apply()
    },
    setAccent(accent: AccentKey) {
      if (!ACCENT_PRESETS.some((p) => p.key === accent)) return
      this.accent = accent
      try {
        localStorage.setItem(ACCENT_STORAGE_KEY, accent)
      } catch {
        // 忽略存储异常
      }
      this.apply()
    },
    init() {
      if (typeof window === 'undefined' || !window.matchMedia) return
      const mq = window.matchMedia('(prefers-color-scheme: dark)')
      const onChange = (e: MediaQueryListEvent) => {
        this.systemDark = e.matches
        this.apply()
      }
      if (mq.addEventListener) mq.addEventListener('change', onChange)
      else if ((mq as unknown as { addListener?: (cb: (e: MediaQueryListEvent) => void) => void }).addListener)
        (mq as unknown as { addListener: (cb: (e: MediaQueryListEvent) => void) => void }).addListener(onChange)
      this.apply()
    },
    apply() {
      if (typeof document === 'undefined') return
      const el = document.documentElement
      const dark = this.isDark
      const p = this.palette
      el.dataset.theme = dark ? 'dark' : 'light'
      el.style.colorScheme = dark ? 'dark' : 'light'
      el.style.setProperty('--ws-primary', p.primary)
      el.style.setProperty('--ws-primary-hover', p.hover)
      el.style.setProperty('--ws-primary-pressed', p.pressed)
      el.style.setProperty('--ws-primary-soft', dark ? p.softDark : p.soft)
      el.style.setProperty('--ws-primary-gradient', p.gradient)
      el.style.setProperty('--ws-sidebar-active', p.primary)
    },
  },
})

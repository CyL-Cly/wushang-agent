import { defineStore } from 'pinia'

export type ThemeMode = 'light' | 'dark' | 'system'

const STORAGE_KEY = 'wushang.theme'

function systemDark(): boolean {
  return typeof window !== 'undefined' && window.matchMedia
    ? window.matchMedia('(prefers-color-scheme: dark)').matches
    : false
}

interface ThemeState {
  mode: ThemeMode
  systemDark: boolean
  primary: string
}

export const useThemeStore = defineStore('theme', {
  state: (): ThemeState => ({
    mode: (localStorage.getItem(STORAGE_KEY) as ThemeMode) || 'system',
    systemDark: systemDark(),
    primary: '#2563eb',
  }),
  getters: {
    isDark: (s) => (s.mode === 'dark' ? true : s.mode === 'light' ? false : s.systemDark),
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
      el.dataset.theme = this.isDark ? 'dark' : 'light'
      el.style.colorScheme = this.isDark ? 'dark' : 'light'
    },
  },
})
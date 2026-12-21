import { defineStore } from 'pinia'
import { api, type UserInfo } from '../api'
import { onUnauthorized } from '../api/client'

interface AuthState {
  loaded: boolean
  loggedIn: boolean
  user: UserInfo | null
  panelName: string
  version: string
}

export const useAuthStore = defineStore('auth', {
  state: (): AuthState => ({
    loaded: false,
    loggedIn: false,
    user: null,
    panelName: 'Wushang 面板',
    version: '',
  }),
  getters: {
    isAdmin: (s) => s.user?.role === 'admin' || s.user?.role === 'administrator',
    mustChange: (s) => !!s.user?.must_change,
  },
  actions: {
    async init(force = false) {
      if (this.loaded && !force) return
      try {
        const st = await api.status()
        this.applyStatus(st)
      } catch {
        this.loggedIn = false
        this.user = null
      } finally {
        this.loaded = true
      }
    },
    applyStatus(st: { logged_in: boolean; panel_name?: string; version?: string; user?: UserInfo }) {
      this.loggedIn = !!st.logged_in
      this.user = st.logged_in && st.user ? st.user : null
      this.panelName = st.logged_in && st.panel_name ? st.panel_name : 'Wushang 面板'
      this.version = st.logged_in && st.version ? st.version : ''
      if (typeof document !== 'undefined') {
        document.title = this.panelName + ' · 服务器面板'
      }
    },
    async login(username: string, password: string) {
      const r = await api.login(username, password)
      this.applyStatus({ ...r, logged_in: true })
      this.loaded = true
      return r
    },
    async logout() {
      try {
        await api.logout()
      } catch {
        // 会话可能已失效，忽略错误并清理本地状态
      }
      this.applyStatus({ logged_in: false })
    },
    clearSession() {
      this.applyStatus({ logged_in: false })
    },
  },
})

onUnauthorized(() => {
  // 延迟到模块初始化完成后再访问 store，避免循环依赖
  import('./auth').then((m) => {
    const auth = m.useAuthStore()
    if (auth.loggedIn) auth.clearSession()
  })
})
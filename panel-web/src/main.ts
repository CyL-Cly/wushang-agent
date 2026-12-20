import { createApp, h } from 'vue'
import { createPinia } from 'pinia'
import {
  NConfigProvider,
  NDialogProvider,
  NMessageProvider,
  NNotificationProvider,
  darkTheme,
  zhCN,
  dateZhCN,
} from 'naive-ui'
import App from './App.vue'
import { router } from './router'
import { useThemeStore } from './stores/theme'
import './styles/main.css'

const app = createApp({
  render() {
    const theme = useThemeStore()
    const p = theme.palette
    const isDark = theme.isDark
    return h(
      NConfigProvider,
      {
        theme: isDark ? darkTheme : null,
        locale: zhCN,
        dateLocale: dateZhCN,
        themeOverrides: {
          common: {
            primaryColor: p.primary,
            primaryColorHover: p.hover,
            primaryColorPressed: p.pressed,
            primaryColorSuppl: p.hover,
            borderRadius: '8px',
            borderRadiusSmall: '6px',
          },
          Card: {
            paddingSmall: '12px 14px',
            paddingMedium: '16px',
            borderRadius: '8px',
            borderColor: isDark ? '#2a3140' : '#e4e8ef',
            color: isDark ? '#171b24' : '#ffffff',
          },
          DataTable: {
            thColor: isDark ? '#1d222d' : '#f6f8fa',
            thColorHover: isDark ? '#242a38' : '#eef1f6',
            tdColorHover: isDark ? '#1d222d' : '#f6f8fa',
            borderColor: isDark ? '#2a3140' : '#e4e8ef',
            thTextColor: isDark ? '#94a3b8' : '#475569',
            thFontWeight: '600',
            borderRadius: '8px',
          },
          Tabs: {
            tabGapSmallLine: '20px',
            tabGapMediumLine: '24px',
            tabFontWeightActive: '600',
            tabTextColorActiveLine: p.primary,
            tabTextColorHoverLine: p.hover,
            barColor: p.primary,
          },
          Progress: {
            railColor: isDark ? '#262d3c' : '#e9edf3',
          },
        },
      },
      {
        default: () =>
          h(NNotificationProvider, null, {
            default: () =>
              h(NDialogProvider, null, {
                default: () =>
                  h(NMessageProvider, { placement: 'top', max: 4 }, { default: () => h(App) }),
              }),
          }),
      },
    )
  },
})

const pinia = createPinia()
app.use(pinia)

const theme = useThemeStore()
theme.init()

app.use(router)
app.mount('#app')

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
    return h(
      NConfigProvider,
      {
        theme: theme.isDark ? darkTheme : null,
        locale: zhCN,
        dateLocale: dateZhCN,
        themeOverrides: {
          common: {
            primaryColor: theme.primary,
            primaryColorHover: '#3b82f6',
            primaryColorPressed: '#1d4ed8',
            primaryColorSuppl: '#3b82f6',
            borderRadius: '6px',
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
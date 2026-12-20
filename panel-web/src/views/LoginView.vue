<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { NAlert, NButton, NIcon, NInput, NTag } from 'naive-ui'
import { LockKeyhole, Moon, Server, ShieldCheck, Sun, User } from 'lucide-vue-next'
import { useAuthStore } from '../stores/auth'
import { useThemeStore } from '../stores/theme'
import { errorMessage } from '../api/client'

const auth = useAuthStore()
const theme = useThemeStore()
const router = useRouter()
const route = useRoute()

const username = ref('')
const password = ref('')
const loading = ref(false)
const error = ref('')
const capsOn = ref(false)

const panelName = computed(() => auth.panelName || 'Wushang 面板')
const version = computed(() => auth.version)
const isHttps = computed(() => typeof window !== 'undefined' && window.location.protocol === 'https:')

onMounted(async () => {
  await auth.init(true)
})

function onKey(e: KeyboardEvent) {
  if (e.getModifierState) capsOn.value = e.getModifierState('CapsLock')
}

async function submit() {
  error.value = ''
  if (!username.value.trim() || !password.value) {
    error.value = '请输入账号和密码'
    return
  }
  loading.value = true
  try {
    await auth.login(username.value.trim(), password.value)
    const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : '/'
    await router.replace(redirect.startsWith('/') ? redirect : '/')
  } catch (e) {
    error.value = errorMessage(e)
    password.value = ''
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="login-page">
    <div class="login-bg-grid" />
    <div class="login-toolbar">
      <n-button quaternary circle :title="theme.isDark ? '切换为明亮主题' : '切换为深色主题'" @click="theme.setMode(theme.isDark ? 'light' : 'dark')">
        <template #icon>
          <n-icon :component="theme.isDark ? Sun : Moon" />
        </template>
      </n-button>
    </div>

    <div class="login-card ws-card">
      <div class="login-brand">
        <div class="login-logo" :style="{ background: theme.palette.gradient }">
          <n-icon :component="Server" :size="24" />
        </div>
        <div class="login-brand-text">
          <div class="login-title">{{ panelName }}</div>
          <div class="login-sub ws-muted">服务器管理面板{{ version ? ` · v${version}` : '' }}</div>
        </div>
      </div>

      <div class="login-badges">
        <n-tag size="tiny" :bordered="false" :type="isHttps ? 'success' : 'warning'">
          <template #icon><n-icon :component="ShieldCheck" :size="12" /></template>
          {{ isHttps ? 'HTTPS 加密通道' : 'HTTP 连接' }}
        </n-tag>
        <n-tag size="tiny" :bordered="false">操作审计保护</n-tag>
      </div>

      <n-alert v-if="error" type="error" :show-icon="true" class="login-alert">{{ error }}</n-alert>

      <form class="login-form" autocomplete="on" @submit.prevent="submit">
        <label class="login-label" for="ws-username">管理员账号</label>
        <n-input
          id="ws-username"
          v-model:value="username"
          size="large"
          placeholder="请输入账号"
          autocomplete="username"
          :input-props="{ autocapitalize: 'off', autocorrect: 'off', spellcheck: false }"
        >
          <template #prefix>
            <n-icon :component="User" />
          </template>
        </n-input>

        <label class="login-label" for="ws-password">登录密码</label>
        <n-input
          id="ws-password"
          v-model:value="password"
          type="password"
          size="large"
          show-password-on="click"
          placeholder="请输入密码"
          autocomplete="current-password"
          @keyup="onKey"
        >
          <template #prefix>
            <n-icon :component="LockKeyhole" />
          </template>
        </n-input>
        <div v-if="capsOn" class="login-caps">大写锁定已开启</div>

        <n-button type="primary" size="large" attr-type="submit" block :loading="loading" class="login-submit">
          登 录
        </n-button>
      </form>

      <div class="login-foot ws-muted">仅限授权管理员访问，所有操作将被审计记录</div>
    </div>
  </div>
</template>

<style scoped>
.login-page {
  min-height: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  position: relative;
  overflow: hidden;
  background: radial-gradient(960px 560px at 12% 8%, var(--ws-primary-soft), transparent 62%),
    radial-gradient(820px 520px at 92% 96%, rgba(14, 165, 233, 0.1), transparent 60%), var(--ws-bg);
}
.login-bg-grid {
  position: absolute;
  inset: 0;
  background-image: linear-gradient(var(--ws-border) 1px, transparent 1px),
    linear-gradient(90deg, var(--ws-border) 1px, transparent 1px);
  background-size: 40px 40px;
  opacity: 0.35;
  pointer-events: none;
  mask-image: radial-gradient(ellipse 70% 65% at 50% 50%, #000 20%, transparent 100%);
}
.login-toolbar {
  position: absolute;
  top: 16px;
  right: 16px;
  z-index: 2;
}
.login-card {
  position: relative;
  z-index: 1;
  width: 100%;
  max-width: 408px;
  padding: 32px 32px 24px;
  border-radius: 12px;
  box-shadow: 0 18px 48px rgba(15, 23, 42, 0.1), 0 2px 8px rgba(15, 23, 42, 0.05);
}
.login-brand {
  display: flex;
  align-items: center;
  gap: 14px;
  margin-bottom: 14px;
}
.login-logo {
  width: 46px;
  height: 46px;
  border-radius: 12px;
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
  box-shadow: 0 6px 16px rgba(0, 0, 0, 0.18);
}
.login-title {
  font-size: 20px;
  font-weight: 700;
  line-height: 1.3;
}
.login-sub {
  font-size: 12.5px;
  margin-top: 2px;
}
.login-badges {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  margin-bottom: 20px;
}
.login-alert {
  margin-bottom: 14px;
}
.login-form {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.login-label {
  font-size: 12.5px;
  font-weight: 500;
  color: var(--ws-text-2);
  margin-top: 8px;
  margin-bottom: 2px;
}
.login-caps {
  color: #f59e0b;
  font-size: 12px;
  margin-top: 4px;
}
.login-submit {
  margin-top: 20px;
  font-weight: 600;
}
.login-foot {
  text-align: center;
  font-size: 11.5px;
  margin-top: 20px;
  padding-top: 14px;
  border-top: 1px dashed var(--ws-border);
}
@media (max-width: 480px) {
  .login-card {
    padding: 24px 20px 18px;
  }
}
</style>

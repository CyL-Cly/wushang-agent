<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { NAlert, NButton, NInput, NIcon } from 'naive-ui'
import { LockKeyhole, Moon, Server, Sun, User } from 'lucide-vue-next'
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
    <div class="login-toolbar">
      <n-button quaternary circle :title="theme.isDark ? '切换为明亮主题' : '切换为深色主题'" @click="theme.setMode(theme.isDark ? 'light' : 'dark')">
        <template #icon>
          <n-icon :component="theme.isDark ? Sun : Moon" />
        </template>
      </n-button>
    </div>

    <div class="login-card ws-card">
      <div class="login-brand">
        <div class="login-logo">
          <n-icon :component="Server" :size="26" />
        </div>
        <div>
          <div class="login-title">{{ panelName }}</div>
          <div class="login-sub ws-muted">服务器管理面板{{ version ? ` · v${version}` : '' }}</div>
        </div>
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
  background: radial-gradient(1200px 600px at 10% 0%, rgba(37, 99, 235, 0.16), transparent 60%),
    radial-gradient(900px 500px at 100% 100%, rgba(14, 165, 233, 0.12), transparent 60%), var(--ws-bg);
}
.login-toolbar {
  position: absolute;
  top: 16px;
  right: 16px;
}
.login-card {
  width: 100%;
  max-width: 400px;
  padding: 32px 32px 24px;
}
.login-brand {
  display: flex;
  align-items: center;
  gap: 14px;
  margin-bottom: 24px;
}
.login-logo {
  width: 48px;
  height: 48px;
  border-radius: 12px;
  background: linear-gradient(135deg, #2563eb, #0ea5e9);
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  flex: none;
}
.login-title {
  font-size: 20px;
  font-weight: 600;
  line-height: 1.3;
}
.login-sub {
  font-size: 13px;
  margin-top: 2px;
}
.login-alert {
  margin-bottom: 16px;
}
.login-form {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.login-label {
  font-size: 13px;
  color: var(--ws-text-2);
  margin-top: 10px;
  margin-bottom: 4px;
}
.login-caps {
  color: #f59e0b;
  font-size: 12px;
  margin-top: 4px;
}
.login-submit {
  margin-top: 22px;
}
.login-foot {
  text-align: center;
  font-size: 12px;
  margin-top: 20px;
}
@media (max-width: 480px) {
  .login-card {
    padding: 24px 20px 18px;
  }
}
</style>
<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  NAlert,
  NButton,
  NIcon,
  NModal,
  NPopconfirm,
  NTag,
  useMessage,
} from 'naive-ui'
import {
  ArrowRight,
  ExternalLink,
  Loader2,
  RefreshCw,
} from 'lucide-vue-next'
import { api, type PanelUpdateInfo } from '../api'
import { errorMessage, formatBytes } from '../api/client'
import { useAuthStore } from '../stores/auth'

const props = defineProps<{
  show: boolean
}>()

const emit = defineEmits<{
  (e: 'update:show', v: boolean): void
  (e: 'checking', v: boolean): void
  (e: 'checked', v: { hasUpdate: boolean; latest: string } | null): void
}>()

const auth = useAuthStore()
const message = useMessage()

const checking = ref(false)
const info = ref<PanelUpdateInfo | null>(null)
const error = ref('')
const upgrading = ref(false)
const confirmShow = ref(false)
const upgradeStage = ref<'downloading' | 'restarting'>('downloading')
const targetVersion = ref('')

let pollTimer: number | null = null
let reloadTimer: number | null = null
let disposed = false

function clearTimers() {
  if (pollTimer !== null) {
    window.clearTimeout(pollTimer)
    pollTimer = null
  }
  if (reloadTimer !== null) {
    window.clearTimeout(reloadTimer)
    reloadTimer = null
  }
}

const currentDisplay = computed(() => info.value?.current || auth.version || '-')

const upgradeStageText = computed(() => {
  const ver = targetVersion.value ? `v${targetVersion.value} ` : ''
  if (upgradeStage.value === 'downloading') {
    return `正在下载并校验 ${ver}更新包，请勿关闭页面…`
  }
  return '更新已启动，正在等待面板重启并恢复连接…'
})

async function checkUpdate() {
  if (checking.value || upgrading.value) return
  checking.value = true
  error.value = ''
  emit('checking', true)
  try {
    const res = await api.checkUpdate()
    if (disposed) return
    info.value = res
    emit('checked', { hasUpdate: res.has_update, latest: res.latest })
  } catch (e) {
    if (disposed) return
    error.value = errorMessage(e)
  } finally {
    if (!disposed) {
      checking.value = false
      emit('checking', false)
    }
  }
}

function pollRestart(target: string, previousVersion: string) {
  let attempts = 0
  const maxAttempts = 40

  const tick = async () => {
    if (disposed) return
    attempts += 1
    try {
      const st = await api.status(true)
      if (disposed) return
      const nextVer = st.version || ''
      if (nextVer && (nextVer === target || nextVer !== previousVersion)) {
        auth.applyStatus(st)
        upgrading.value = false
        emit('checked', { hasUpdate: false, latest: nextVer })
        message.success(`面板已更新至 v${nextVer}，即将刷新页面`)
        reloadTimer = window.setTimeout(() => {
          if (!disposed) window.location.reload()
        }, 1200)
        return
      }
    } catch {
      // 面板重启期间请求失败属于正常现象，继续轮询
    }
    if (attempts >= maxAttempts) {
      upgrading.value = false
      error.value = '等待面板重启超时，请稍后手动刷新页面或执行 journalctl -u wushang-agent 查看状态'
      return
    }
    pollTimer = window.setTimeout(tick, 2000)
  }

  pollTimer = window.setTimeout(tick, 2500)
}

async function applyUpdate() {
  if (upgrading.value || !info.value) return
  const previousVersion = info.value.current || auth.version || ''
  targetVersion.value = info.value.latest
  upgrading.value = true
  upgradeStage.value = 'downloading'
  error.value = ''
  clearTimers()
  try {
    const res = await api.applyUpdate()
    if (disposed) return
    if (res.up_to_date) {
      upgrading.value = false
      message.info(`当前已是最新版本 v${res.latest || res.current}`)
      await checkUpdate()
      return
    }
    if (res.started) {
      const target = res.target || targetVersion.value
      targetVersion.value = target
      upgradeStage.value = 'restarting'
      pollRestart(target, previousVersion)
    } else {
      upgrading.value = false
      error.value = '更新未启动，请稍后重试'
    }
  } catch (e) {
    if (disposed) return
    upgrading.value = false
    error.value = errorMessage(e)
  }
}

function confirmUpdate() {
  confirmShow.value = false
  void applyUpdate()
}

function closeModal() {
  if (upgrading.value) return
  confirmShow.value = false
  emit('update:show', false)
}

watch(
  () => props.show,
  (visible) => {
    if (!visible) {
      confirmShow.value = false
      return
    }
    if (!upgrading.value) {
      void checkUpdate()
    }
  },
)

onBeforeUnmount(() => {
  disposed = true
  clearTimers()
})
</script>

<template>
  <n-modal
    :show="show"
    preset="card"
    title="面板更新"
    :style="{ width: 'min(480px, 94vw)' }"
    :mask-closable="!upgrading"
    :closable="!upgrading"
    :close-on-esc="!upgrading"
    @update:show="(v: boolean) => { if (!v) closeModal() }"
  >
    <div v-if="upgrading" class="update-upgrading">
      <n-alert type="warning" :show-icon="false">
        <div class="update-inline">
          <n-icon :component="Loader2" :size="16" class="update-spin" />
          <span>{{ upgradeStageText }}</span>
        </div>
      </n-alert>
    </div>

    <div v-else-if="checking" class="update-loading">
      <n-icon :component="Loader2" :size="20" class="update-spin" />
      <span>正在检查最新版本…</span>
    </div>

    <template v-else>
      <n-alert v-if="error" type="error" :show-icon="true" class="update-alert">
        <div class="update-error-row">
          <span>{{ error }}</span>
          <n-button size="tiny" secondary @click="checkUpdate">重试</n-button>
        </div>
      </n-alert>

      <template v-if="info">
        <div class="update-versions">
          <div class="ver-box">
            <div class="ver-label">当前版本</div>
            <div class="ver-num ws-mono">v{{ currentDisplay }}</div>
          </div>
          <n-icon :component="ArrowRight" :size="18" class="ver-arrow" />
          <div class="ver-box">
            <div class="ver-label">
              最新版本
              <n-tag
                size="tiny"
                :bordered="false"
                :type="info.has_update ? 'success' : 'default'"
                style="margin-left: 6px"
              >
                {{ info.has_update ? '发现新版本' : '已是最新' }}
              </n-tag>
            </div>
            <div class="ver-num ws-mono" :class="{ latest: info.has_update }">v{{ info.latest }}</div>
          </div>
        </div>

        <div class="update-meta">
          <span v-if="info.size > 0" class="ws-muted">更新包大小：{{ formatBytes(info.size) }}</span>
          <a
            v-if="info.release_url"
            :href="info.release_url"
            target="_blank"
            rel="noopener noreferrer"
            class="ws-link update-rel-link"
          >
            <span>查看发布说明</span>
            <n-icon :component="ExternalLink" :size="13" />
          </a>
        </div>

        <n-alert v-if="!info.has_update" type="success" :show-icon="true" class="update-alert">
          当前已是最新版本，无需更新。
        </n-alert>
        <template v-else>
          <n-alert type="info" :show-icon="true" class="update-alert">
            更新前会自动备份面板数据库与证书；若新版本启动或健康检查失败，将自动回滚到当前版本。
          </n-alert>
          <n-alert v-if="!auth.isAdmin" type="warning" :show-icon="true" class="update-alert">
            当前账号为只读权限，仅管理员可执行面板更新。
          </n-alert>
          <n-alert v-else-if="!info.can_upgrade" type="warning" :show-icon="true" class="update-alert">
            {{ info.upgrade_hint || '当前环境不支持在线自动更新，请参考发布说明手动升级。' }}
          </n-alert>
        </template>
      </template>
    </template>

    <template #footer>
      <div class="update-foot">
        <n-button secondary :disabled="checking || upgrading" @click="checkUpdate">
          <template #icon><n-icon :component="RefreshCw" :size="14" /></template>
          重新检查
        </n-button>
        <div class="update-foot-right">
          <n-button secondary :disabled="upgrading" @click="closeModal">关闭</n-button>
          <n-popconfirm
            v-if="info?.has_update && info.can_upgrade && auth.isAdmin"
            :show="confirmShow"
            positive-text="确认更新"
            negative-text="取消"
            @update:show="(v: boolean) => { confirmShow = (!checking && !upgrading) ? v : false }"
            @positive-click="confirmUpdate"
            @negative-click="confirmShow = false"
          >
            <template #trigger>
              <n-button type="primary" :loading="upgrading" :disabled="checking || upgrading">立即更新</n-button>
            </template>
            确认将面板从 v{{ currentDisplay }} 更新至 v{{ info.latest }}？更新期间面板将短暂重启。
          </n-popconfirm>
        </div>
      </div>
    </template>
  </n-modal>
</template>

<style scoped>
.update-loading {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 28px 0;
  color: var(--ws-text-2);
  font-size: 13.5px;
}
.update-upgrading {
  padding: 12px 0;
}
.update-inline {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13.5px;
}
.update-spin {
  animation: update-spin 1.1s linear infinite;
  flex: none;
}
@keyframes update-spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}
.update-versions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 14px;
  border-radius: 8px;
  border: 1px solid var(--ws-border);
  background: var(--ws-bg-soft);
}
.ver-box {
  flex: 1;
  min-width: 0;
}
.ver-label {
  display: flex;
  align-items: center;
  font-size: 12px;
  color: var(--ws-text-2);
  margin-bottom: 4px;
}
.ver-num {
  font-size: 18px;
  font-weight: 700;
  color: var(--ws-text);
}
.ver-num.latest {
  color: var(--ws-primary);
}
.ver-arrow {
  color: var(--ws-text-2);
  flex: none;
}
.update-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-top: 10px;
  font-size: 12.5px;
}
.update-rel-link {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  margin-left: auto;
}
.update-alert {
  margin-top: 12px;
}
.update-error-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.update-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  width: 100%;
}
.update-foot-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
</style>

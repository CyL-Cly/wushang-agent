<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { NAlert, NButton, NCard, NDescriptions, NDescriptionsItem, NSpace, NTag, useMessage } from 'naive-ui'
import { RefreshCw, Play, Square, RotateCw, Power, CheckCircle2 } from 'lucide-vue-next'
import { siteApi } from '../../api/modules'
import { errorMessage } from '../../api/client'
import { useThemeStore } from '../../stores/theme'
import CodeEditor from '../../components/CodeEditor.vue'

const message = useMessage()
const theme = useThemeStore()

const info = ref<Record<string, any> | null>(null)
const busy = ref('')
const output = ref('')
const config = reactive({ show: false, path: '', content: '', saving: false })

async function load() {
  try {
    info.value = await siteApi.webInfo()
  } catch (e) {
    message.error('获取信息失败：' + errorMessage(e))
  }
}

async function act(action: string) {
  busy.value = action
  output.value = ''
  try {
    const r = await siteApi.webAction(action)
    output.value = r.output || ''
    message.success('操作已完成')
    await load()
  } catch (e) {
    message.error('操作失败：' + errorMessage(e))
  } finally {
    busy.value = ''
  }
}

async function openConfig() {
  try {
    const r = await siteApi.webConfig()
    config.path = r.path
    config.content = r.content
    config.show = true
  } catch (e) {
    message.error('读取配置失败：' + errorMessage(e))
  }
}

async function saveConfig() {
  config.saving = true
  try {
    const r = await siteApi.saveWebConfig(config.content)
    output.value = r.output || ''
    message.success('配置已保存并通过语法检查')
    config.show = false
    await load()
  } catch (e) {
    message.error('保存失败：' + errorMessage(e))
  } finally {
    config.saving = false
  }
}

onMounted(load)
</script>

<template>
  <div class="ws-page">
    <div class="ws-page-head">
      <div>
        <h1 class="ws-page-title">Web 服务器</h1>
        <div class="ws-muted head-sub">Nginx 与 OpenResty 可同时安装；面板按当前生效的 Web 服务器写入站点配置。</div>
      </div>
      <n-space>
        <n-button secondary @click="load">
          <template #icon><RefreshCw :size="15" /></template>
          刷新
        </n-button>
        <n-button secondary :disabled="!info?.installed" @click="openConfig">主配置</n-button>
      </n-space>
    </div>

    <n-alert v-if="info && !info.installed" type="warning" :show-icon="true" style="margin-bottom: 12px">
      尚未安装 Nginx 或 OpenResty，请到「软件商店」安装。
    </n-alert>

    <n-card v-if="info" :bordered="true">
      <n-descriptions :column="2" label-placement="left" size="small">
        <n-descriptions-item label="当前服务">{{ info.display || '-' }}</n-descriptions-item>
        <n-descriptions-item label="版本">{{ info.version || '-' }}</n-descriptions-item>
        <n-descriptions-item label="运行状态">
          <n-tag size="small" :bordered="false" :type="info.running ? 'success' : 'error'">{{ info.running ? `运行中（PID ${info.pid}）` : '未运行' }}</n-tag>
        </n-descriptions-item>
        <n-descriptions-item label="已安装">{{ [info.nginx_installed ? 'Nginx' : '', info.openresty_installed ? 'OpenResty' : ''].filter(Boolean).join('、') || '无' }}</n-descriptions-item>
        <n-descriptions-item label="主配置">{{ info.config_path }}</n-descriptions-item>
        <n-descriptions-item label="站点目录">{{ info.sites_dir }}</n-descriptions-item>
        <n-descriptions-item label="可执行文件">{{ info.bin }}</n-descriptions-item>
        <n-descriptions-item label="日志目录">{{ info.log_dir }}</n-descriptions-item>
      </n-descriptions>

      <n-space style="margin-top: 14px">
        <n-button type="primary" :disabled="!info.installed" :loading="busy === 'start'" @click="act('start')">
          <template #icon><Play :size="15" /></template>
          启动
        </n-button>
        <n-button secondary :disabled="!info.installed" :loading="busy === 'stop'" @click="act('stop')">
          <template #icon><Square :size="15" /></template>
          停止
        </n-button>
        <n-button secondary :disabled="!info.installed" :loading="busy === 'reload'" @click="act('reload')">
          <template #icon><RotateCw :size="15" /></template>
          平滑重载
        </n-button>
        <n-button secondary :disabled="!info.installed" :loading="busy === 'restart'" @click="act('restart')">
          <template #icon><Power :size="15" /></template>
          重启
        </n-button>
        <n-button secondary :disabled="!info.installed" :loading="busy === 'test'" @click="act('test')">
          <template #icon><CheckCircle2 :size="15" /></template>
          配置语法检查
        </n-button>
      </n-space>

      <pre v-if="output" class="out-box">{{ output }}</pre>
    </n-card>

    <n-card v-if="config.show" :bordered="true" style="margin-top: 12px" :title="`主配置 · ${config.path}`">
      <CodeEditor v-model="config.content" language="ini" :dark="theme.isDark" height="520px" @save="saveConfig" />
      <n-space style="margin-top: 10px">
        <n-button type="primary" :loading="config.saving" @click="saveConfig">保存并检查</n-button>
        <n-button quaternary @click="config.show = false">收起</n-button>
      </n-space>
      <n-alert type="info" :show-icon="true" style="margin-top: 10px">
        保存时会先执行语法检查；检查失败会自动恢复原配置。
      </n-alert>
    </n-card>
  </div>
</template>

<style scoped>
.head-sub {
  font-size: 13px;
  margin-top: 4px;
}
.out-box {
  margin-top: 12px;
  background: var(--ws-bg-2);
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  padding: 10px;
  font-size: 12px;
  max-height: 260px;
  overflow: auto;
  white-space: pre-wrap;
}
</style>

<script setup lang="ts">
import { NButton, NModal, NSpace } from 'naive-ui'
import { unsavedController as controller, unsavedPrompt as prompt } from '../composables/useUnsavedGuard'
</script>

<template>
  <n-modal
    :show="!!prompt"
    preset="dialog"
    type="warning"
    :title="prompt?.title"
    :closable="false"
    :mask-closable="!prompt?.saving"
    :close-on-esc="!prompt?.saving"
    @update:show="(show: boolean) => { if (!show) controller.cancel() }"
  >
    {{ prompt?.description }}
    <template #action>
      <n-space justify="end">
        <n-button :disabled="prompt?.saving" @click="controller.cancel">取消</n-button>
        <n-button type="error" secondary :disabled="prompt?.saving" @click="controller.discard">不保存离开</n-button>
        <n-button v-if="prompt?.canSave" type="primary" :loading="prompt.saving" @click="controller.save">
          保存并离开
        </n-button>
      </n-space>
    </template>
  </n-modal>
</template>

<script setup lang="ts">
// Monaco 编辑器按需加载：只有真正打开编辑页面时才会下载编辑器核心与语言服务 chunk。
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import EditorWorker from 'monaco-editor/esm/vs/editor/editor.worker?worker'
import JsonWorker from 'monaco-editor/esm/vs/language/json/json.worker?worker'

type MonacoModule = typeof import('monaco-editor')
type IStandaloneCodeEditor = import('monaco-editor').editor.IStandaloneCodeEditor

const props = withDefaults(
  defineProps<{
    modelValue: string
    language?: string
    readOnly?: boolean
    dark?: boolean
    height?: string
  }>(),
  { language: 'plaintext', readOnly: false, dark: false, height: '420px' },
)
const emit = defineEmits<{
  (e: 'update:modelValue', v: string): void
  (e: 'save', v: string): void
}>()

const el = ref<HTMLDivElement | null>(null)
let monaco: MonacoModule | null = null
let editor: IStandaloneCodeEditor | null = null
let disposed = false
let suppress = false

function workerEnvInstalled() {
  const g = self as unknown as { MonacoEnvironment?: { getWorker: (_id: string, label: string) => Worker } }
  if (g.MonacoEnvironment) return
  g.MonacoEnvironment = {
    getWorker(_id: string, label: string) {
      if (label === 'json') return new JsonWorker()
      return new EditorWorker()
    },
  }
}

onMounted(async () => {
  workerEnvInstalled()
  const mod = await import('monaco-editor')
  if (disposed || !el.value) return
  monaco = mod
  monaco.editor.defineTheme('wushang-dark', {
    base: 'vs-dark',
    inherit: true,
    rules: [],
    colors: { 'editor.background': '#18181c' },
  })
  editor = monaco.editor.create(el.value, {
    value: props.modelValue,
    language: props.language,
    theme: props.dark ? 'wushang-dark' : 'vs',
    readOnly: props.readOnly,
    automaticLayout: true,
    minimap: { enabled: false },
    fontSize: 13,
    tabSize: 2,
    scrollBeyondLastLine: false,
    wordWrap: 'on',
    renderWhitespace: 'selection',
  })
  editor.onDidChangeModelContent(() => {
    if (!editor || suppress) return
    emit('update:modelValue', editor.getValue())
  })
  editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS, () => {
    if (editor) emit('save', editor.getValue())
  })
})

watch(
  () => props.modelValue,
  (v) => {
    if (!editor || editor.getValue() === v) return
    suppress = true
    editor.setValue(v)
    suppress = false
  },
)

watch(
  () => props.language,
  (v) => {
    if (!monaco || !editor) return
    const model = editor.getModel()
    if (model) monaco.editor.setModelLanguage(model, v)
  },
)

watch(
  () => props.readOnly,
  (v) => editor?.updateOptions({ readOnly: v }),
)

watch(
  () => props.dark,
  (v) => {
    if (monaco) monaco.editor.setTheme(v ? 'wushang-dark' : 'vs')
  },
)

onBeforeUnmount(() => {
  disposed = true
  if (editor) {
    editor.dispose()
    editor = null
  }
  monaco = null
})

defineExpose({
  focus: () => editor?.focus(),
  getValue: () => editor?.getValue() ?? props.modelValue,
})
</script>

<template>
  <div ref="el" class="code-editor" :style="{ height: height }"></div>
</template>

<style scoped>
.code-editor {
  width: 100%;
  border: 1px solid var(--ws-border);
  border-radius: 6px;
  overflow: hidden;
}
</style>
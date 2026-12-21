<script setup lang="ts">
// Monaco 编辑器按需加载：只打包核心编辑功能、JSON 语言服务及服务器运维常用语法高亮，
// 避免引入 ts.worker / css.worker / html.worker 等体积庞大的无关语言服务（减少 ~8.7 MB）。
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
let monacoLoadPromise: Promise<MonacoModule> | null = null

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

async function loadMonaco(): Promise<MonacoModule> {
  if (!monacoLoadPromise) {
    monacoLoadPromise = (async () => {
      const [api] = await Promise.all([
        import('monaco-editor/esm/vs/editor/edcore.main.js'),
        import('monaco-editor/esm/vs/language/json/monaco.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/ini/ini.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/yaml/yaml.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/shell/shell.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/javascript/javascript.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/typescript/typescript.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/html/html.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/css/css.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/xml/xml.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/sql/sql.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/lua/lua.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/dockerfile/dockerfile.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/python/python.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/markdown/markdown.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/php/php.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/go/go.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/rust/rust.contribution.js'),
        import('monaco-editor/esm/vs/basic-languages/cpp/cpp.contribution.js'),
      ])
      return api as unknown as MonacoModule
    })()
  }
  return monacoLoadPromise
}

onMounted(async () => {
  workerEnvInstalled()
  const mod = await loadMonaco()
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

export interface UnsavedOptions {
  title?: string
  description?: string
  onSave?: () => boolean | Promise<boolean>
}

export interface UnsavedPrompt {
  title: string
  description: string
  canSave: boolean
  saving: boolean
}

export function shouldPrompt(dirty: boolean, path: string, loggedIn: boolean) {
  return dirty && !(path === '/login' && !loggedIn)
}

export function createUnsavedController(render: (prompt: UnsavedPrompt | null) => void) {
  let pending: {
    owner: symbol
    prompt: UnsavedPrompt
    onSave: UnsavedOptions['onSave']
    resolve: (leave: boolean) => void
  } | null = null

  function finish(leave: boolean) {
    if (!pending) return
    pending.resolve(leave)
    pending = null
    render(null)
  }

  function request(owner: symbol, { title, description, onSave }: UnsavedOptions) {
    return new Promise<boolean>((resolve) => {
      // Only the latest navigation can win. Reuse an in-flight save for this view.
      if (pending?.owner === owner) {
        pending.resolve(false)
        pending.resolve = resolve
        return
      }
      finish(false)
      const prompt = {
        title: title ?? '有未保存的更改',
        description: description ?? '离开此页面将丢失未保存的更改。',
        canSave: !!onSave,
        saving: false,
      }
      pending = { owner, prompt, onSave, resolve }
      render(prompt)
    })
  }

  async function save() {
    const current = pending
    if (!current?.onSave || current.prompt.saving) return
    current.prompt = { ...current.prompt, saving: true }
    render(current.prompt)
    let saved = false
    try {
      saved = (await current.onSave()) === true
    } catch {
      // The view owns validation and error messages. Stay on the draft.
    } finally {
      if (pending === current) finish(saved)
    }
  }

  return {
    request,
    save,
    cancel() {
      if (!pending?.prompt.saving) finish(false)
    },
    discard() {
      if (!pending?.prompt.saving) finish(true)
    },
    dismiss(owner: symbol) {
      if (pending?.owner === owner) finish(false)
    },
  }
}

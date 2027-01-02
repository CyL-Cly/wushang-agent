import { onBeforeUnmount, shallowRef, toValue, watch, type Ref } from 'vue'
import { onBeforeRouteLeave, type RouteLocationNormalized } from 'vue-router'
import { useAuthStore } from '../stores/auth'
import { createUnsavedController, shouldPrompt, type UnsavedOptions, type UnsavedPrompt } from '../utils/unsavedGuard'

export interface UnsavedGuardOptions extends UnsavedOptions {
  dirty: Ref<boolean> | (() => boolean)
  canLeave?: (to: RouteLocationNormalized) => boolean
}

export const unsavedPrompt = shallowRef<UnsavedPrompt | null>(null)
export const unsavedController = createUnsavedController((prompt) => {
  unsavedPrompt.value = prompt
})

/** Call once in a routed view. The returned guard also protects local editor switches. */
export function useUnsavedGuard(options: UnsavedGuardOptions) {
  const auth = useAuthStore()
  const owner = Symbol()
  const dirty = () => toValue(options.dirty)

  function preventUnload(event: BeforeUnloadEvent) {
    event.preventDefault()
    event.returnValue = true
  }

  watch(dirty, (value, _, onCleanup) => {
    if (!value || typeof window === 'undefined') return
    window.addEventListener('beforeunload', preventUnload)
    onCleanup(() => window.removeEventListener('beforeunload', preventUnload))
  }, { immediate: true, flush: 'sync' })

  function confirmLeave(to?: RouteLocationNormalized) {
    if (!shouldPrompt(dirty(), to?.path ?? '', auth.loggedIn) || (to && options.canLeave?.(to))) {
      unsavedController.dismiss(owner)
      return true
    }
    return unsavedController.request(owner, options)
  }

  onBeforeRouteLeave(confirmLeave)
  onBeforeUnmount(() => unsavedController.dismiss(owner))
  return confirmLeave
}

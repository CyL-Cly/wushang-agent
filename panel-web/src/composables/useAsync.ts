import { ref, shallowRef } from 'vue'
import { errorMessage } from '../api/client'

// Minimal async loader used by list pages: keeps data / loading / error in one
// place and never throws into the render path.
export function useAsync<T>(loader: () => Promise<T>) {
  const data = shallowRef<T | null>(null)
  const loading = ref(false)
  const error = ref('')
  const loaded = ref(false)

  async function run(): Promise<T | null> {
    loading.value = true
    try {
      const result = await loader()
      data.value = result
      error.value = ''
      loaded.value = true
      return result
    } catch (e) {
      error.value = errorMessage(e)
      return null
    } finally {
      loading.value = false
    }
  }

  // Silent refresh for background polling: keeps the table from flashing its
  // loading overlay every few seconds.
  async function poll(): Promise<T | null> {
    try {
      const result = await loader()
      data.value = result
      error.value = ''
      loaded.value = true
      return result
    } catch (e) {
      error.value = errorMessage(e)
      return null
    }
  }

  return { data, loading, error, loaded, run, poll }
}

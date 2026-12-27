/**
 * Runs an admin action and, when core answers that a fresh step-up is needed, holds the action
 * until the user confirms their password (and code), then runs it again. The same flow as the
 * kill switch and the node page's baseline acceptance, shared so node actions do not copy it.
 */
export function useStepUpAction() {
  const busy = ref(false)
  const failed = ref<string | null>(null)
  const confirming = ref(false)
  const password = ref('')
  const totpCode = ref('')
  const pending = shallowRef<{ label: string; run: () => Promise<void> } | null>(null)

  async function perform(label: string, run: () => Promise<void>): Promise<boolean> {
    busy.value = true
    failed.value = null
    try {
      await run()
      pending.value = null
      return true
    } catch (e: any) {
      if (isStepUpRequired(e)) {
        pending.value = { label, run }
        confirming.value = true
        return false
      }
      failed.value = errorDetail(e, `${label} did not complete.`)
      return false
    } finally {
      busy.value = false
    }
  }

  async function confirm(): Promise<boolean> {
    const action = pending.value
    if (!action) return false
    busy.value = true
    failed.value = null
    try {
      await stepUp(password.value, totpCode.value.trim() || undefined)
    } catch (e: any) {
      failed.value = errorDetail(e, 'Re-authentication failed.')
      busy.value = false
      return false
    } finally {
      password.value = ''
      totpCode.value = ''
    }
    confirming.value = false
    busy.value = false
    return perform(action.label, action.run)
  }

  function cancel() {
    confirming.value = false
    pending.value = null
    password.value = ''
    totpCode.value = ''
    failed.value = null
  }

  return { busy, failed, confirming, password, totpCode, perform, confirm, cancel }
}

<script setup lang="ts">
import type { Me } from '~/composables/useApi'

const props = defineProps<{ nodeId: string; displayName: string }>()
const emit = defineEmits<{ close: []; done: [] }>()

const { data: me } = useNuxtData<Me | null>('me')
const mfaEnabled = computed(() => !!me.value?.mfa_enabled)
const typed = ref('')
const action = useStepUpAction()
const { busy, failed, confirming, password, totpCode } = action
const ready = computed(() => revokeConfirmed(typed.value, props.displayName))

async function revoke() {
  if (!ready.value) return
  const ok = await action.perform('Revoke', async () => {
    await api(`nodes/${props.nodeId}`, { method: 'DELETE' })
  })
  if (ok) emit('done')
}

async function confirm() {
  if (await action.confirm()) emit('done')
}
</script>

<template>
  <ModalDialog title="Revoke this node" label-id="revoke-node-title" @close="emit('close')">
    <p class="lead">
      <strong><UntrustedText :text="props.displayName" /></strong> stops being able to fetch tasks or
      send results, and its asset is retired. Its history stays. To bring the host back, enrol it
      again with a new token. This cannot be undone.
    </p>
    <form class="field" @submit.prevent="revoke">
      <label class="field">
        <span class="lbl">Type the node's name to confirm</span>
        <input v-model="typed" class="mono" autocomplete="off" spellcheck="false" :disabled="confirming">
      </label>
      <div v-if="!confirming" class="acts">
        <button class="btn danger" type="submit" :disabled="busy || !ready">Revoke</button>
        <button class="btn" type="button" @click="emit('close')">Cancel</button>
      </div>
    </form>
    <StepUpPrompt
      v-if="confirming" v-model:password="password" v-model:totp-code="totpCode"
      :busy="busy" :mfa-enabled="mfaEnabled" action="revoke this node"
      @confirm="confirm" @cancel="action.cancel"
    />
    <p v-if="failed" class="failed" role="alert">{{ failed }}</p>
  </ModalDialog>
</template>

<style scoped>
.lead { margin: 0; font-size: .82rem; line-height: 1.55; color: var(--ink-2); }
.field { display: flex; flex-direction: column; gap: .35rem; margin: 0; }
.lbl { font-size: .76rem; color: var(--ink-2); }
input { font: inherit; font-size: .82rem; padding: .45rem .6rem; border-radius: 7px;
        border: 1px solid var(--rule); background: var(--plane); color: var(--ink); }
.acts { display: flex; justify-content: flex-end; gap: .5rem; margin-top: .3rem; }
.btn.danger:not(:disabled) { border-color: var(--crit); color: var(--crit); }
.failed { margin: 0; font-size: .78rem; color: var(--crit); }
</style>
